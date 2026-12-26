// PackageKit-only helper. It removes the previous application ACL and grants
// the newly installed, signed agent access without showing a Keychain prompt.
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char service[] = "org.deviceproof.agent.signing";
static const char account[] = "enclave-v1";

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
    if (search) CFRelease(search);
    return status;
}

static bool contains(CFArrayRef values, CFStringRef value) {
    return CFArrayContainsValue(values, CFRangeMake(0, CFArrayGetCount(values)), value);
}

static bool is_read_authorization(CFArrayRef actions) {
    return contains(actions, kSecACLAuthorizationDecrypt) ||
           contains(actions, kSecACLAuthorizationKeychainItemRead) ||
           contains(actions, kSecACLAuthorizationAny);
}

static bool is_metadata_authorization(CFArrayRef actions) {
    return contains(actions, kSecACLAuthorizationPartitionID) ||
           contains(actions, kSecACLAuthorizationIntegrity);
}

// Generic-password reads use decrypt. Also reset any application lists on
// other operations. Keep owner, partition/integrity and unrestricted non-read
// entries intact. A NULL decrypt list would allow every application.
static OSStatus clear_applications(SecACLRef acl, bool verify, bool *has_read, bool *changed) {
    CFArrayRef actions = SecACLCopyAuthorizations(acl);
    if (!actions) return errSecInvalidACL;
    bool metadata = is_metadata_authorization(actions);
    bool read = is_read_authorization(actions);
    CFRelease(actions);
    if (metadata) return read ? errSecInvalidACL : errSecSuccess;
    if (read) *has_read = true;

    CFArrayRef apps = NULL;
    CFStringRef description = NULL;
    SecKeychainPromptSelector prompt = 0;
    OSStatus status = SecACLCopyContents(acl, &apps, &description, &prompt);
    if (status == errSecSuccess && (apps ? CFArrayGetCount(apps) > 0 : read)) {
        if (verify || !description) {
            status = errSecInvalidACL;
        } else {
            CFArrayRef empty = CFArrayCreate(NULL, NULL, 0, &kCFTypeArrayCallBacks);
            status = empty ? SecACLSetContents(acl, empty, description, prompt) : errSecAllocate;
            if (empty) CFRelease(empty);
            if (status == errSecSuccess) *changed = true;
        }
    }
    if (description) CFRelease(description);
    if (apps) CFRelease(apps);
    return status;
}

static OSStatus bind_application(SecACLRef acl, SecTrustedApplicationRef application,
                                 bool *has_read) {
    CFArrayRef actions = SecACLCopyAuthorizations(acl);
    if (!actions) return errSecInvalidACL;
    bool metadata = is_metadata_authorization(actions);
    bool read = is_read_authorization(actions);
    CFRelease(actions);
    if (metadata) return read ? errSecInvalidACL : errSecSuccess;
    if (!read) return errSecSuccess;

    CFArrayRef old_apps = NULL;
    CFStringRef description = NULL;
    SecKeychainPromptSelector prompt = 0;
    OSStatus status = SecACLCopyContents(acl, &old_apps, &description, &prompt);
    if (status == errSecSuccess) {
        const void *value = application;
        CFArrayRef new_apps = CFArrayCreate(NULL, &value, 1, &kCFTypeArrayCallBacks);
        status = new_apps ? SecACLSetContents(acl, new_apps, description, prompt) : errSecAllocate;
        if (new_apps) CFRelease(new_apps);
        if (status == errSecSuccess) *has_read = true;
    }
    if (description) CFRelease(description);
    if (old_apps) CFRelease(old_apps);
    return status;
}

static OSStatus reset_or_verify(SecKeychainItemRef item, bool verify) {
    SecAccessRef access = NULL;
    CFArrayRef entries = NULL;
    OSStatus status = SecKeychainItemCopyAccess(item, &access);
    if (status != errSecSuccess) return status;
    status = SecAccessCopyACLList(access, &entries);
    bool has_read = false;
    bool changed = false;
    if (status == errSecSuccess && !entries) status = errSecInvalidACL;
    for (CFIndex i = 0; status == errSecSuccess && i < CFArrayGetCount(entries); ++i) {
        SecACLRef acl = (SecACLRef)CFArrayGetValueAtIndex(entries, i);
        status = clear_applications(acl, verify, &has_read, &changed);
    }
    if (status == errSecSuccess && !has_read) status = errSecInvalidACL;
    // Persist once, only after every entry was processed successfully.
    if (status == errSecSuccess && changed) status = SecKeychainItemSetAccess(item, access);
    if (entries) CFRelease(entries);
    CFRelease(access);
    return status;
}

static OSStatus bind_to_application(SecKeychainItemRef item, const char *path) {
    SecTrustedApplicationRef application = NULL;
    OSStatus status = SecTrustedApplicationCreateFromPath(path, &application);
    if (status != errSecSuccess) return status;

    SecAccessRef access = NULL;
    CFArrayRef entries = NULL;
    status = SecKeychainItemCopyAccess(item, &access);
    if (status == errSecSuccess) status = SecAccessCopyACLList(access, &entries);
    if (status == errSecSuccess && !entries) status = errSecInvalidACL;
    bool has_read = false;
    bool changed = false;
    for (CFIndex i = 0; status == errSecSuccess && i < CFArrayGetCount(entries); ++i) {
        SecACLRef acl = (SecACLRef)CFArrayGetValueAtIndex(entries, i);
        CFArrayRef actions = SecACLCopyAuthorizations(acl);
        if (!actions) {
            status = errSecInvalidACL;
            break;
        }
        bool read = is_read_authorization(actions);
        CFRelease(actions);
        OSStatus acl_status = bind_application(acl, application, &has_read);
        if (acl_status != errSecSuccess) {
            status = acl_status;
        } else if (read) {
            changed = true;
        }
    }
    if (status == errSecSuccess && !has_read) status = errSecInvalidACL;
    if (status == errSecSuccess && changed) status = SecKeychainItemSetAccess(item, access);
    if (entries) CFRelease(entries);
    if (access) CFRelease(access);
    CFRelease(application);
    return status;
}

int main(int argc, char **argv) {
    bool bind = argc == 3 && strcmp(argv[1], "bind") == 0;
    if (geteuid() != 0 || (argc != 2 && !bind)) return 2;
    alarm(120);
    bool unbind = strcmp(argv[1], "unbind") == 0;
    bool verify = strcmp(argv[1], "verify-empty") == 0;
    if (!unbind && !verify && !bind && strcmp(argv[1], "status") != 0) return 2;

    SecKeychainRef keychain = NULL;
    SecKeychainItemRef item = NULL;
    SecKeychainStatus flags = 0;
    OSStatus status = SecKeychainOpen("/Library/Keychains/System.keychain", &keychain);
    if (status == errSecSuccess) status = SecKeychainGetStatus(keychain, &flags);
    if (status == errSecSuccess && !(flags & kSecUnlockStateStatus)) status = errSecInteractionNotAllowed;
    if (status == errSecSuccess) {
        status = find_device_item(keychain, &item);
        if (!unbind && !verify) {
            if (status == errSecItemNotFound) {
                puts("absent");
                status = errSecSuccess;
            } else if (status == errSecSuccess) {
                puts("present");
            }
        } else if (status == errSecSuccess) {
            if (unbind) {
                status = reset_or_verify(item, false);
                CFRelease(item);
                item = NULL;
                if (status == errSecSuccess) status = find_device_item(keychain, &item);
            }
            if (status == errSecSuccess && verify) status = reset_or_verify(item, true);
            if (status == errSecSuccess && bind) status = bind_to_application(item, argv[2]);
        }
    }
    if (item) CFRelease(item);
    if (keychain) CFRelease(keychain);
    if (status == errSecSuccess) return 0;
    fprintf(stderr, "Device key access operation failed (OSStatus %d).\n", (int)status);
    return 1;
}
