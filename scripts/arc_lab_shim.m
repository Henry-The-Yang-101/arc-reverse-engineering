// Process-local test instrumentation. Never changes the host clock or Keychain.
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <CloudKit/CloudKit.h>
#import <objc/runtime.h>
#include <pwd.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>

extern char *_dirhelper(int, char *, size_t);

#define INTERPOSE(replacement, original) \
  __attribute__((used)) static struct { const void *new; const void *old; } \
  ip_##original __attribute__((section("__DATA,__interpose"))) = \
  { (const void *)&replacement, (const void *)&original };

static long long offset(void) {
    const char *value = getenv("ARC_LAB_CLOCK_OFFSET");
    return value ? strtoll(value, NULL, 10) : 0;
}
static const char *home(void) { return getenv("ARC_LAB_HOME"); }
static double walltime(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return ts.tv_sec + offset() + ts.tv_nsec / 1e9;
}
static int lab_gettimeofday(struct timeval *tv, void *tz) {
    int result = gettimeofday(tv, tz);
    if (result == 0 && tv) tv->tv_sec += offset();
    return result;
}
static int lab_clock_gettime(clockid_t clock, struct timespec *ts) {
    int result = clock_gettime(clock, ts);
    if (result == 0 && clock == CLOCK_REALTIME) ts->tv_sec += offset();
    return result;
}
static uint64_t lab_clock_gettime_nsec_np(clockid_t clock) {
    uint64_t result = clock_gettime_nsec_np(clock);
    return clock == CLOCK_REALTIME ? result + offset() * 1000000000LL : result;
}
static time_t lab_time(time_t *out) {
    time_t result = (time_t)walltime();
    if (out) *out = result;
    return result;
}
static CFAbsoluteTime lab_CFAbsoluteTimeGetCurrent(void) {
    return walltime() - kCFAbsoluteTimeIntervalSince1970;
}
static NSString *lab_NSHomeDirectory(void) {
    return home() ? [NSString stringWithUTF8String:home()] : NSHomeDirectory();
}
static struct passwd *lab_getpwuid(uid_t uid) {
    struct passwd *original = getpwuid(uid);
    static _Thread_local struct passwd copy;
    if (!original || uid != getuid() || !home()) return original;
    copy = *original;
    copy.pw_dir = (char *)home();
    return &copy;
}
static int lab_getpwuid_r(uid_t uid, struct passwd *pwd, char *buf, size_t n,
                         struct passwd **result) {
    int status = getpwuid_r(uid, pwd, buf, n, result);
    if (!status && *result && uid == getuid() && home()) pwd->pw_dir = (char *)home();
    return status;
}
static size_t lab_confstr(int name, char *buf, size_t n) {
    const char *replacement = NULL;
    if (name == _CS_DARWIN_USER_TEMP_DIR) replacement = getenv("TMPDIR");
    if (name == _CS_DARWIN_USER_CACHE_DIR || name == _CS_DARWIN_USER_DIR)
        replacement = getenv("ARC_LAB_CACHE");
    if (!replacement) return confstr(name, buf, n);
    size_t length = strlen(replacement) + 1;
    if (buf && n) strlcpy(buf, replacement, n);
    return length;
}
static char *lab_dirhelper(int which, char *path, size_t size) {
    const char *value = getenv(which == 1 ? "TMPDIR" : "ARC_LAB_CACHE");
    if (!value) return _dirhelper(which, path, size);
    if (strlen(value) >= size) { errno = ERANGE; return NULL; }
    strlcpy(path, value, size);
    return path;
}
// A second boundary in addition to Seatbelt denying the SecurityServer services.
static OSStatus lab_SecItemCopyMatching(CFDictionaryRef q, CFTypeRef *r) {
    if (r) *r = NULL; return errSecItemNotFound;
}
static OSStatus lab_SecItemAdd(CFDictionaryRef q, CFTypeRef *r) {
    if (r) *r = NULL; return errSecInteractionNotAllowed;
}
static OSStatus lab_SecItemUpdate(CFDictionaryRef q, CFDictionaryRef a) {
    return errSecInteractionNotAllowed;
}
static OSStatus lab_SecItemDelete(CFDictionaryRef q) { return errSecInteractionNotAllowed; }

INTERPOSE(lab_gettimeofday, gettimeofday)
INTERPOSE(lab_clock_gettime, clock_gettime)
INTERPOSE(lab_clock_gettime_nsec_np, clock_gettime_nsec_np)
INTERPOSE(lab_time, time)
INTERPOSE(lab_CFAbsoluteTimeGetCurrent, CFAbsoluteTimeGetCurrent)
INTERPOSE(lab_NSHomeDirectory, NSHomeDirectory)
INTERPOSE(lab_getpwuid, getpwuid)
INTERPOSE(lab_getpwuid_r, getpwuid_r)
INTERPOSE(lab_confstr, confstr)
INTERPOSE(lab_dirhelper, _dirhelper)
INTERPOSE(lab_SecItemCopyMatching, SecItemCopyMatching)
INTERPOSE(lab_SecItemAdd, SecItemAdd)
INTERPOSE(lab_SecItemUpdate, SecItemUpdate)
INTERPOSE(lab_SecItemDelete, SecItemDelete)

@interface NSFileManager (ArcLab)
- (NSURL *)arcLabURLForDirectory:(NSSearchPathDirectory)directory inDomain:(NSSearchPathDomainMask)domain appropriateForURL:(NSURL *)url create:(BOOL)create error:(NSError **)error;
@end
@implementation NSFileManager (ArcLab)
- (NSURL *)arcLabURLForDirectory:(NSSearchPathDirectory)directory inDomain:(NSSearchPathDomainMask)domain appropriateForURL:(NSURL *)url create:(BOOL)create error:(NSError **)error {
    if (directory == NSItemReplacementDirectory && getenv("TMPDIR")) {
        char template[PATH_MAX];
        snprintf(template, sizeof(template), "%satomic-XXXXXX", getenv("TMPDIR"));
        char *path = mkdtemp(template);
        if (path) return [NSURL fileURLWithPath:@(path) isDirectory:YES];
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
        return nil;
    }
    return [self arcLabURLForDirectory:directory inDomain:domain appropriateForURL:url create:create error:error];
}
@end

// The ad-hoc lab has no iCloud entitlement. Report an unavailable local-only
// cloud account rather than letting CKContainer throw during initialization.
@interface ArcLabCloudContainer : NSObject
@property(readonly) NSString *containerIdentifier;
@end
@implementation ArcLabCloudContainer
- (NSString *)containerIdentifier { return @"local.arc-preservation.offline"; }
- (id)privateCloudDatabase { return nil; }
- (id)publicCloudDatabase { return nil; }
- (id)sharedCloudDatabase { return nil; }
- (void)accountStatusWithCompletionHandler:(void (^)(CKAccountStatus, NSError *))handler {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{ handler(CKAccountStatusNoAccount, nil); });
}
@end
static id lab_cloudContainer(id self, SEL cmd, ...) {
    static ArcLabCloudContainer *container;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ container = [ArcLabCloudContainer new]; });
    return container;
}

@interface ArcLabUserMetadata : NSObject @end
@implementation ArcLabUserMetadata
- (NSDate *)creationDate { return [NSDate dateWithTimeIntervalSince1970:1704067200]; }
- (NSDate *)lastSignInDate { return [self creationDate]; }
@end
@interface ArcLabUserMethods : NSObject @end
@implementation ArcLabUserMethods
- (NSString *)uid { return @"arc-offline-synthetic-user"; }
- (NSString *)displayName { return @"Offline Lab"; }
- (NSString *)email { return @"offline@example.invalid"; }
- (NSURL *)photoURL { return nil; }
- (NSString *)phoneNumber { return nil; }
- (NSString *)tenantID { return nil; }
- (BOOL)isAnonymous { return NO; }
- (BOOL)isEmailVerified { return YES; }
- (NSArray *)providerData { return @[]; }
- (NSString *)providerID { return @"local-offline-lab"; }
- (id)metadata { return [ArcLabUserMetadata new]; }
- (NSString *)rawAccessToken { return @"ARC_OFFLINE_LAB_NOT_A_REAL_TOKEN"; }
- (NSString *)refreshToken { return nil; }
- (NSDate *)accessTokenExpirationDate { return [NSDate distantFuture]; }
- (void)reloadWithCompletion:(void (^)(NSError *))handler { if (handler) handler(nil); }
- (void)getIDTokenWithCompletion:(void (^)(NSString *, NSError *))handler { handler([self rawAccessToken], nil); }
- (void)getIDTokenForcingRefresh:(BOOL)refresh completion:(void (^)(NSString *, NSError *))handler { handler([self rawAccessToken], nil); }
@end
static id lab_user(id self, SEL cmd) {
    fprintf(stderr, "ARC_LAB local Firebase user requested\n");
    static id user;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Class subclass = objc_allocateClassPair(NSClassFromString(@"FIRUser"), "ArcLabSyntheticFIRUser", 0);
        unsigned count = 0;
        Method *methods = class_copyMethodList(ArcLabUserMethods.class, &count);
        for (unsigned i = 0; i < count; i++) class_addMethod(subclass, method_getName(methods[i]), method_getImplementation(methods[i]), method_getTypeEncoding(methods[i]));
        free(methods);
        objc_registerClassPair(subclass);
        user = class_createInstance(subclass, 0);
    });
    return user;
}
static id lab_authListener(id auth, SEL cmd, void (^handler)(id, id)) {
    fprintf(stderr, "ARC_LAB local Firebase listener %s\n", sel_getName(cmd));
    id handle = [NSObject new];
    dispatch_async(dispatch_get_main_queue(), ^{ handler(auth, lab_user(nil, NULL)); });
    return handle;
}
static void lab_removeListener(id self, SEL cmd, id handle) {}
static NSString *lab_userID(id self, SEL cmd) { return @"arc-offline-synthetic-user"; }

__attribute__((constructor)) static void start(void) {
    method_setImplementation(class_getClassMethod(CKContainer.class, @selector(defaultContainer)), (IMP)lab_cloudContainer);
    method_setImplementation(class_getClassMethod(CKContainer.class, @selector(containerWithIdentifier:)), (IMP)lab_cloudContainer);
    method_exchangeImplementations(class_getInstanceMethod(NSFileManager.class, @selector(URLForDirectory:inDomain:appropriateForURL:create:error:)), class_getInstanceMethod(NSFileManager.class, @selector(arcLabURLForDirectory:inDomain:appropriateForURL:create:error:)));
    if (getenv("ARC_LAB_SYNTHETIC_AUTH")) {
        Class auth = NSClassFromString(@"FIRAuth");
        if (auth) {
            method_setImplementation(class_getInstanceMethod(auth, @selector(currentUser)), (IMP)lab_user);
            method_setImplementation(class_getInstanceMethod(auth, NSSelectorFromString(@"getUserID")), (IMP)lab_userID);
            method_setImplementation(class_getInstanceMethod(auth, NSSelectorFromString(@"addAuthStateDidChangeListener:")), (IMP)lab_authListener);
            method_setImplementation(class_getInstanceMethod(auth, NSSelectorFromString(@"addIDTokenDidChangeListener:")), (IMP)lab_authListener);
            method_setImplementation(class_getInstanceMethod(auth, NSSelectorFromString(@"removeAuthStateDidChangeListener:")), (IMP)lab_removeListener);
            method_setImplementation(class_getInstanceMethod(auth, NSSelectorFromString(@"removeIDTokenDidChangeListener:")), (IMP)lab_removeListener);
            fprintf(stderr, "ARC_LAB_SYNTHETIC_AUTH installed; no real credential\n");
        }
    }
    fprintf(stderr, "ARC_LAB_SHIM pid=%d offset=%lld home=%s\n", getpid(), offset(), home());
}
