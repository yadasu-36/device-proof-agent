// Exercise the real helper entry point with an in-memory Security API fixture.
// No operation in this test opens or modifies a user's Keychain.
#define SecKeychainOpen fixture_open
#define SecKeychainGetStatus fixture_status
#define SecKeychainSetUserInteractionAllowed fixture_interaction
#define SecKeychainSearchCreateFromAttributes fixture_search
#define SecKeychainSearchCopyNext fixture_next
#define SecKeychainItemCopyAccess fixture_copy_access
#define SecAccessCopyACLList fixture_acl_list
#define SecACLCopyAuthorizations fixture_actions
#define SecACLCopyContents fixture_contents
#define SecACLSetContents fixture_set_contents
#define SecKeychainItemSetAccess fixture_set_access
#define SecTrustedApplicationCreateFromPath fixture_application
#define SecTrustedApplicationCopyData fixture_application_data
#define geteuid fixture_uid
#define SecStaticCodeCreateWithPath fixture_code
#define SecStaticCodeCheckValidity fixture_code_validity
#define main device_access_main
#ifndef DPA_ACCESS_SOURCE
#define DPA_ACCESS_SOURCE "../packaging/macos/device-key-access.c"
#endif
#include DPA_ACCESS_SOURCE
#undef main
#include <assert.h>

static CFArrayRef saved_read, saved_change, pending_read, pending_change;
static unsigned writes, searches, search_position, item_count = 1, interaction_calls;
static bool discard_write, invalid_agent, ambiguous_read;
static SecKeychainStatus keychain_flags = kSecReadPermStatus | kSecUnlockStateStatus;
static OSStatus query_error, write_error;
static const char fixture_path[] = "/Library/Application Support/Device Proof Agent/bin/device-proof-agent";

static void replace_array(CFArrayRef *target, CFArrayRef source) {
    if (*target) CFRelease(*target);
    *target = source ? CFRetain(source) : NULL;
}

static CFArrayRef application_list(CFStringRef application) {
    const void *value = application;
    return CFArrayCreate(NULL, application ? &value : NULL, application ? 1 : 0, &kCFTypeArrayCallBacks);
}

static void reset_fixture(CFStringRef application) {
    CFArrayRef list = application_list(application);
    replace_array(&saved_read, list);
    replace_array(&saved_change, list);
    CFRelease(list);
    writes = searches = search_position = interaction_calls = 0;
    item_count = 1;
    discard_write = invalid_agent = ambiguous_read = false;
    query_error = write_error = errSecSuccess;
    keychain_flags = kSecReadPermStatus | kSecUnlockStateStatus;
}

OSStatus fixture_code(CFURLRef url, SecCSFlags flags, SecStaticCodeRef *code) {
    (void)flags;
    UInt8 path[1024];
    assert(CFURLGetFileSystemRepresentation(url, true, path, sizeof(path)));
    assert(strcmp((char *)path, fixture_path) == 0);
    *code = (SecStaticCodeRef)CFRetain(CFSTR("agent-code"));
    return errSecSuccess;
}
OSStatus fixture_code_validity(SecStaticCodeRef code, SecCSFlags flags, SecRequirementRef requirement) {
    assert(code && requirement);
    assert((flags & kSecCSCheckAllArchitectures) && (flags & kSecCSStrictValidate));
    return invalid_agent ? errSecCSReqFailed : errSecSuccess;
}

uid_t fixture_uid(void) { return 0; }
OSStatus fixture_interaction(Boolean allowed) {
    assert(!allowed);
    ++interaction_calls;
    return errSecSuccess;
}
OSStatus fixture_open(const char *path, SecKeychainRef *keychain) {
    assert(strcmp(path, "/Library/Keychains/System.keychain") == 0);
    *keychain = (SecKeychainRef)CFRetain(CFSTR("keychain"));
    return errSecSuccess;
}
OSStatus fixture_status(SecKeychainRef keychain, SecKeychainStatus *flags) {
    (void)keychain;
    *flags = keychain_flags;
    return errSecSuccess;
}
OSStatus fixture_search(CFTypeRef keychain, SecItemClass kind,
                        const SecKeychainAttributeList *attributes, SecKeychainSearchRef *search) {
    (void)keychain;
    assert(kind == kSecGenericPasswordItemClass && attributes->count == 2);
    assert(attributes->attr[0].tag == kSecServiceItemAttr);
    assert(attributes->attr[0].length == strlen("org.deviceproof.agent.signing"));
    assert(!memcmp(attributes->attr[0].data, "org.deviceproof.agent.signing", attributes->attr[0].length));
    assert(attributes->attr[1].tag == kSecAccountItemAttr);
    assert(attributes->attr[1].length == strlen("enclave-v1"));
    assert(!memcmp(attributes->attr[1].data, "enclave-v1", attributes->attr[1].length));
    ++searches;
    if (query_error) return query_error;
    search_position = 0;
    *search = (SecKeychainSearchRef)CFRetain(CFSTR("search"));
    return errSecSuccess;
}
OSStatus fixture_next(SecKeychainSearchRef search, SecKeychainItemRef *item) {
    (void)search;
    if (search_position++ >= item_count) return errSecItemNotFound;
    *item = (SecKeychainItemRef)CFRetain(CFSTR("item"));
    return errSecSuccess;
}
OSStatus fixture_copy_access(SecKeychainItemRef item, SecAccessRef *access) {
    (void)item;
    replace_array(&pending_read, saved_read);
    replace_array(&pending_change, saved_change);
    *access = (SecAccessRef)CFRetain(CFSTR("access"));
    return errSecSuccess;
}
OSStatus fixture_acl_list(SecAccessRef access, CFArrayRef *entries) {
    (void)access;
    const void *values[] = {CFSTR("read"), CFSTR("change"), CFSTR("partition")};
    if (ambiguous_read) values[1] = CFSTR("read");
    *entries = CFArrayCreate(NULL, values, 3, &kCFTypeArrayCallBacks);
    return errSecSuccess;
}
CFArrayRef fixture_actions(SecACLRef acl) {
    const void *action = CFEqual(acl, CFSTR("read")) ? kSecACLAuthorizationDecrypt :
        CFEqual(acl, CFSTR("change")) ? kSecACLAuthorizationChangeACL : kSecACLAuthorizationPartitionID;
    return CFArrayCreate(NULL, &action, 1, &kCFTypeArrayCallBacks);
}
OSStatus fixture_contents(SecACLRef acl, CFArrayRef *applications, CFStringRef *description,
                          SecKeychainPromptSelector *prompt) {
    assert(CFEqual(acl, CFSTR("read")));
    CFArrayRef list = CFEqual(acl, CFSTR("read")) ? pending_read : pending_change;
    *applications = list ? CFRetain(list) : NULL;
    *description = CFRetain(CFSTR("device identity"));
    *prompt = 0;
    return errSecSuccess;
}
OSStatus fixture_set_contents(SecACLRef acl, CFArrayRef applications, CFStringRef description,
                              SecKeychainPromptSelector prompt) {
    (void)description;
    (void)prompt;
    assert(CFEqual(acl, CFSTR("read")));
    assert(applications && CFArrayGetCount(applications) == 1); // Never clear the ACL or grant everyone.
    replace_array(CFEqual(acl, CFSTR("read")) ? &pending_read : &pending_change, applications);
    return errSecSuccess;
}
OSStatus fixture_set_access(SecKeychainItemRef item, SecAccessRef access) {
    (void)item;
    (void)access;
    ++writes;
    if (write_error) return write_error;
    if (!discard_write) {
        replace_array(&saved_read, pending_read);
        replace_array(&saved_change, pending_change);
    }
    return errSecSuccess;
}
OSStatus fixture_application(const char *path, SecTrustedApplicationRef *application) {
    assert(strcmp(path, fixture_path) == 0);
    *application = (SecTrustedApplicationRef)CFRetain(CFSTR("signed-new-agent"));
    return errSecSuccess;
}
OSStatus fixture_application_data(SecTrustedApplicationRef application, CFDataRef *data) {
    // The previous and current agent occupy the same path. Path comparison
    // alone cannot establish that a migration worked.
    const char *path = CFEqual(application, CFSTR("foreign")) ? "/Applications/Other" : fixture_path;
    *data = CFDataCreate(NULL, (const UInt8 *)path, strlen(path) + 1);
    return *data ? errSecSuccess : errSecAllocate;
}

static int invoke(const char *command, bool with_path) {
    char *arguments[] = {"device-key-access", (char *)command, (char *)fixture_path, NULL};
    return device_access_main(with_path ? 3 : 2, arguments);
}

int main(void) {
    reset_fixture(CFSTR("old-agent"));
    keychain_flags = kSecReadPermStatus;
    assert(invoke("status", false) == 0 && searches == 1 && writes == 0);
    assert(invoke("unbind", false) == 2 && invoke("bind", true) == 2 && writes == 0);
    assert(invoke("repair-empty", true) == 1 && writes == 0);
    assert(invoke("migrate", true) == 0 && writes == 1);
    assert(CFArrayGetCount(saved_read) == 1);
    assert(CFEqual(CFArrayGetValueAtIndex(saved_read, 0), CFSTR("signed-new-agent")));
    assert(CFArrayGetCount(saved_change) == 1);
    assert(CFEqual(CFArrayGetValueAtIndex(saved_change, 0), CFSTR("old-agent")));
    assert(invoke("verify-bound", true) == 0 && writes == 1);
    assert(interaction_calls > 0);

    // Recovery from the empty ACL left by old installers.
    reset_fixture(NULL);
    assert(invoke("verify-bound", true) == 1 && writes == 0);
    assert(invoke("repair-empty", true) == 0 && writes == 1);
    assert(invoke("verify-bound", true) == 0 && writes == 1);
    assert(invoke("repair-empty", true) == 1 && writes == 1);

    reset_fixture(CFSTR("old-agent"));
    write_error = errSecInteractionNotAllowed;
    assert(invoke("migrate", true) == 1 && writes == 1);
    assert(CFEqual(CFArrayGetValueAtIndex(saved_read, 0), CFSTR("old-agent")));
    reset_fixture(NULL);
    discard_write = true;
    assert(invoke("migrate", true) == 0 && writes == 1);
    assert(invoke("verify-bound", true) == 1 && writes == 1);

    reset_fixture(CFSTR("foreign"));
    assert(invoke("migrate", true) == 1 && writes == 0);
    reset_fixture(NULL);
    replace_array(&saved_read, NULL);
    assert(invoke("repair-empty", true) == 1 && writes == 0);
    assert(invoke("migrate", true) == 1 && writes == 0);
    reset_fixture(NULL);
    invalid_agent = true;
    assert(invoke("repair-empty", true) == 1 && writes == 0);
    assert(invoke("migrate", true) == 1 && writes == 0);
    reset_fixture(NULL);
    ambiguous_read = true;
    assert(invoke("migrate", true) == 1 && writes == 0);
    reset_fixture(NULL);
    query_error = errSecInteractionNotAllowed;
    assert(invoke("status", false) == 1 && searches == 1 && writes == 0);
    assert(invoke("migrate", true) == 1 && writes == 0);
    reset_fixture(NULL);
    item_count = 0;
    keychain_flags = 0;
    assert(invoke("status", false) == 1);
    keychain_flags = kSecReadPermStatus;
    assert(invoke("status", false) == 0 && writes == 0);
    assert(invoke("migrate", true) == 1 && writes == 0);
    item_count = 2;
    assert(invoke("migrate", true) == 1 && writes == 0);
    char *invalid[] = {"device-key-access", "migrate", "/tmp/other-agent", NULL};
    assert(device_access_main(3, invalid) == 2 && writes == 0);

    replace_array(&saved_read, NULL);
    replace_array(&saved_change, NULL);
    replace_array(&pending_read, NULL);
    replace_array(&pending_change, NULL);
    puts("Single ACL write, legacy and empty ACLs, unrelated grants and signer rejection passed (fixture).");
    return 0;
}
