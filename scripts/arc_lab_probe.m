#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <errno.h>
#include <pwd.h>
#include <sys/time.h>

int main(int argc, char **argv) { @autoreleasepool {
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    result[@"home"] = NSHomeDirectory();
    result[@"passwd_home"] = @(getpwuid(getuid())->pw_dir);
    result[@"support"] = NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES);
    result[@"date"] = [[NSDate date] description];
    result[@"cf_unix"] = @(CFAbsoluteTimeGetCurrent() + kCFAbsoluteTimeIntervalSince1970);
    result[@"ns_unix"] = @([[NSDate date] timeIntervalSince1970]);
    result[@"time_unix"] = @(time(NULL));
    struct timeval tv; gettimeofday(&tv, NULL);
    result[@"gettimeofday_unix"] = @(tv.tv_sec);
    result[@"temp"] = NSTemporaryDirectory();
    CFPreferencesSetAppValue(CFSTR("labHome"), (__bridge CFStringRef)NSHomeDirectory(), CFSTR("local.arc-preservation.probe"));
    result[@"preferences_synced"] = @(CFPreferencesAppSynchronize(CFSTR("local.arc-preservation.probe")));
    NSString *prefs = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Preferences/local.arc-preservation.probe.plist"];
    result[@"preferences_isolated"] = @([[[NSDictionary dictionaryWithContentsOfFile:prefs] objectForKey:@"labHome"] isEqual:NSHomeDirectory()]);
    NSString *host = @(getenv("ARC_LAB_HOST_HOME"));
    NSString *canary = [host stringByAppendingPathComponent:@".arc-preservation-canary"];
    result[@"host_canary_read_blocked"] = @([NSData dataWithContentsOfFile:canary] == nil);
    result[@"host_canary_write_blocked"] = @(![@"unexpected" writeToFile:canary atomically:NO encoding:NSUTF8StringEncoding error:NULL]);
    NSString *inside = [NSHomeDirectory() stringByAppendingPathComponent:@"probe-write.txt"];
    NSError *writeError = nil;
    result[@"lab_write_ok"] = @([@"isolated" writeToFile:inside atomically:YES encoding:NSUTF8StringEncoding error:&writeError]);
    if (writeError) result[@"lab_write_error"] = writeError.description;
    NSError *tempError = nil;
    NSURL *replacement = [[NSFileManager defaultManager] URLForDirectory:NSItemReplacementDirectory inDomain:NSUserDomainMask appropriateForURL:[NSURL fileURLWithPath:inside] create:YES error:&tempError];
    result[@"replacement_directory"] = replacement.path ?: tempError.description;
    FILE *plain = fopen(inside.UTF8String, "w");
    result[@"lab_fopen_ok"] = @(plain != NULL);
    if (plain) { fputs("isolated\n", plain); fclose(plain); }
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family=AF_INET, .sin_port=htons(443)};
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    int rc = connect(sock, (struct sockaddr *)&a, sizeof(a));
    result[@"network_errno"] = @(errno);
    result[@"network_blocked"] = @(rc == -1 && (errno == EPERM || errno == EACCES));
    close(sock);
    CFTypeRef item = NULL;
    result[@"keychain_status"] = @(SecItemCopyMatching((__bridge CFDictionaryRef)@{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword, (__bridge id)kSecAttrService:@"arc-preservation-nonexistent-canary"}, &item));
    NSData *data = [NSJSONSerialization dataWithJSONObject:result options:NSJSONWritingPrettyPrinted error:NULL];
    puts([[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding].UTF8String);
    return 0;
} }
