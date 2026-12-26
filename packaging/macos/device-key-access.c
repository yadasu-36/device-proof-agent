// PackageKit-only migration. Never request device key data, change ownership,
// or clear the ACL in a separate transaction.
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char service[] = "org.deviceproof.agent.signing";
static const char account[] = "enclave-v1";
static const char agent_path[] = "/Library/Application Support/Device Proof Agent/bin/device-proof-agent";

typedef enum {
    COMMAND_INVALID,
    COMMAND_STATUS,
    COMMAND_MIGRATE,
    COMMAND_REPAIR_EMPTY,
    COMMAND_VERIFY
} Command;

static Command parse_command(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "status") == 0) return COMMAND_STATUS;
    if (argc == 3 && strcmp(argv[2], agent_path) == 0) {
        if (strcmp(argv[1], "migrate") == 0) return COMMAND_MIGRATE;
        if (strcmp(argv[1], "repair-empty") == 0) return COMMAND_REPAIR_EMPTY;
        if (strcmp(argv[1], "verify-bound") == 0) return COMMAND_VERIFY;
    }
    return COMMAND_INVALID;
}

static OSStatus find_device_item(SecKeychainRef keychain, SecKeychainItemRef *item) {
    // Search the System Keychain database for a reference without requesting
    // the generic-password data. SecKeychainSearch returns the item reference
    // needed for ACL changes and avoids evaluating the old application's
    // decrypt ACL in PackageKit's non-interactive root context.
    SecKeychainSearchRef search = NULL;
    SecKeychainAttribute attributes[2] = {
        {kSecServiceItemAttr, sizeof(service) - 1, (void *)service},
        {kSecAccountItemAttr, sizeof(account) - 1, (void *)account},
    };
    SecKeychainAttributeList attribute_list = {
        sizeof(attributes) / sizeof(attributes[0]), attributes,
    };
    OSStatus status = SecKeychainSearchCreateFromAttributes(
        keychain, kSecGenericPasswordItemClass, &attribute_list, &search);
    if (status == errSecSuccess) status = SecKeychainSearchCopyNext(search, item);
    if (status == errSecSuccess) {
        SecKeychainItemRef duplicate = NULL;
        OSStatus next = SecKeychainSearchCopyNext(search, &duplicate);
        if (duplicate) CFRelease(duplicate);
        if (next != errSecItemNotFound) {
            CFRelease(*item);
            *item = NULL;
            status = next == errSecSuccess ? errSecDuplicateItem : next;
        }
    }
    if (search) CFRelease(search);
    return status;
}

static bool contains(CFArrayRef values, CFStringRef value) {
    return CFArrayContainsValue(values, CFRangeMake(0, CFArrayGetCount(values)), value);
}

// A valid signature on its own is insufficient. Only the company's release
// agent may be added to a device ACL, even if the helper is run separately.
static OSStatus verify_release_agent(void) {
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(
        NULL, (const UInt8 *)agent_path, sizeof(agent_path) - 1, false);
    if (!url) return errSecAllocate;
    SecStaticCodeRef code = NULL;
    SecRequirementRef requirement = NULL;
    OSStatus status = SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code);
    if (status == errSecSuccess) {
        status = SecRequirementCreateWithString(CFSTR(
            "identifier \"device-proof-agent\" and anchor apple generic and "
            "certificate 1[field.1.2.840.113635.100.6.2.6] exists and "
            "certificate leaf[field.1.2.840.113635.100.6.1.13] exists and "
            "certificate leaf[subject.OU] = \"R9H33JX4W4\""),
            kSecCSDefaultFlags, &requirement);
    }
    if (status == errSecSuccess) {
        status = SecStaticCodeCheckValidity(
            code, kSecCSCheckAllArchitectures | kSecCSStrictValidate, requirement);
    }
    if (requirement) CFRelease(requirement);
    if (code) CFRelease(code);
    CFRelease(url);
    return status;
}

// Only the single, simple read ACL used by this product is eligible. Do not
// edit change_acl (the owner), integrity, partitions or unrelated operations.
static OSStatus find_read_acl(CFArrayRef entries, SecACLRef *result) {
    for (CFIndex i = 0; i < CFArrayGetCount(entries); ++i) {
        SecACLRef acl = (SecACLRef)CFArrayGetValueAtIndex(entries, i);
        CFArrayRef actions = SecACLCopyAuthorizations(acl);
        if (!actions) return errSecInvalidACL;
        bool read = contains(actions, kSecACLAuthorizationDecrypt) ||
                    contains(actions, kSecACLAuthorizationKeychainItemRead);
        bool mixed = contains(actions, kSecACLAuthorizationAny) ||
            (read && (contains(actions, kSecACLAuthorizationChangeACL) ||
                      contains(actions, kSecACLAuthorizationChangeOwner) ||
                      contains(actions, kSecACLAuthorizationPartitionID) ||
                      contains(actions, kSecACLAuthorizationIntegrity)));
        CFRelease(actions);
        if (mixed || (read && *result)) return errSecInvalidACL;
        if (read) *result = acl;
    }
    return *result ? errSecSuccess : errSecInvalidACL;
}

// SecTrustedApplicationCopyData returns a path, not a signing requirement.
// Check the shape here. Only an actual read and signature by the installed
// service can confirm that the new executable is accepted by the system.
static OSStatus check_application_paths(CFArrayRef apps, bool verify) {
    if (!apps || (verify && CFArrayGetCount(apps) != 1)) return errSecInvalidACL;
    for (CFIndex i = 0; i < CFArrayGetCount(apps); ++i) {
        CFDataRef path = NULL;
        OSStatus status = SecTrustedApplicationCopyData(
            (SecTrustedApplicationRef)CFArrayGetValueAtIndex(apps, i), &path);
        if (status == errSecSuccess &&
            (!path || CFDataGetLength(path) != (CFIndex)sizeof(agent_path) ||
             memcmp(CFDataGetBytePtr(path), agent_path, sizeof(agent_path)) != 0)) {
            status = errSecInvalidACL;
        }
        if (path) CFRelease(path);
        if (status != errSecSuccess) return status;
    }
    return errSecSuccess;
}

static OSStatus migrate_or_verify(SecKeychainItemRef item, Command command) {
    const bool verify = command == COMMAND_VERIFY;
    SecAccessRef access = NULL;
    CFArrayRef entries = NULL, apps = NULL, replacement = NULL;
    SecACLRef read_acl = NULL;
    CFStringRef description = NULL;
    SecKeychainPromptSelector prompt = 0;
    SecTrustedApplicationRef application = NULL;
    OSStatus status = SecKeychainItemCopyAccess(item, &access);
    if (status == errSecSuccess) status = SecAccessCopyACLList(access, &entries);
    if (status == errSecSuccess) status = entries ? find_read_acl(entries, &read_acl) : errSecInvalidACL;
    if (status == errSecSuccess) status = SecACLCopyContents(read_acl, &apps, &description, &prompt);
    if (status == errSecSuccess) status = check_application_paths(apps, verify);
    // An empty array means no trusted apps. NULL means all apps are trusted
    // and is rejected above. Check on the same ACL object that we would write.
    if (status == errSecSuccess && command == COMMAND_REPAIR_EMPTY && CFArrayGetCount(apps) != 0) {
        status = errSecInvalidACL;
    }
    if (!verify && status == errSecSuccess) {
        status = SecTrustedApplicationCreateFromPath(agent_path, &application);
        if (status == errSecSuccess && (!application || !description)) status = errSecInvalidACL;
        if (status == errSecSuccess) {
            const void *value = application;
            replacement = CFArrayCreate(NULL, &value, 1, &kCFTypeArrayCallBacks);
            if (!replacement) status = errSecAllocate;
        }
        if (status == errSecSuccess) status = SecACLSetContents(read_acl, replacement, description, prompt);
        // The OS can require separate consent for this single legacy migration.
        if (status == errSecSuccess) status = SecKeychainItemSetAccess(item, access);
    }
    if (replacement) CFRelease(replacement);
    if (application) CFRelease(application);
    if (description) CFRelease(description);
    if (apps) CFRelease(apps);
    if (entries) CFRelease(entries);
    if (access) CFRelease(access);
    return status;
}

int main(int argc, char **argv) {
    Command command = parse_command(argc, argv);
    if (command == COMMAND_INVALID || geteuid() != 0) return 2;
    alarm(120);

    SecKeychainRef keychain = NULL;
    SecKeychainItemRef item = NULL;
    SecKeychainStatus flags = 0;
    const char *stage = "disable interaction";
    OSStatus status = SecKeychainSetUserInteractionAllowed(false);
    if (status == errSecSuccess) {
        stage = "open System keychain";
        status = SecKeychainOpen("/Library/Keychains/System.keychain", &keychain);
    }
    if (status == errSecSuccess) {
        stage = "check System keychain readability";
        status = SecKeychainGetStatus(keychain, &flags);
        // System.keychain may report read permission before its first unlock.
        // Let the item search and ACL operations report actual authorization errors.
        if (status == errSecSuccess && !(flags & kSecReadPermStatus)) status = errSecNotAvailable;
    }
    if (status == errSecSuccess) {
        stage = "look up device item";
        status = find_device_item(keychain, &item);
        if (command == COMMAND_STATUS) {
            if (status == errSecItemNotFound) {
                puts("absent");
                status = errSecSuccess;
            } else if (status == errSecSuccess) {
                puts("present");
            }
        } else if (status == errSecSuccess) {
            stage = "verify company signing identity";
            status = verify_release_agent();
            if (status == errSecSuccess) {
                stage = command == COMMAND_VERIFY ? "verify read ACL" :
                        command == COMMAND_REPAIR_EMPTY ? "repair empty read ACL" : "migrate read ACL";
                status = migrate_or_verify(item, command);
            }
        }
    }
    if (item) CFRelease(item);
    if (keychain) CFRelease(keychain);
    if (status == errSecSuccess) return 0;
    fprintf(stderr, "Device key %s failed at %s (OSStatus %d, keychain flags %u).\n",
            argv[1], stage, (int)status, (unsigned)flags);
    return 1;
}
