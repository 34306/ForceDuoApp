#import "FDSandbox.h"
#import "Hotd0gShim.h"
#include <dlfcn.h>
#include <xpc/xpc.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

static NSMutableString *gDiag;
NSString *FDLastGrantDiagnostic(void) { return gDiag ? [gDiag copy] : @""; }
#define DIAG(...) do { if (!gDiag) gDiag = [NSMutableString string]; [gDiag appendFormat:__VA_ARGS__]; } while (0)

#pragma mark - Entitlements (diagnostics only; hotd0g grants need no App Group)

static id copyEntitlement(NSString *key) {
    void *security = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_NOW);
    if (!security) return nil;
    void *(*createTask)(CFAllocatorRef) = dlsym(security, "SecTaskCreateFromSelf");
    CFTypeRef (*copyValue)(void *, CFStringRef, CFErrorRef *) = dlsym(security, "SecTaskCopyValueForEntitlement");
    void (*releaseFn)(void *) = dlsym(RTLD_DEFAULT, "CFRelease");
    id value = nil;
    if (createTask && copyValue && releaseFn) {
        void *task = createTask(kCFAllocatorDefault);
        if (task) {
            CFErrorRef err = NULL;
            value = CFBridgingRelease(copyValue(task, (__bridge CFStringRef)key, &err));
            if (err) releaseFn(err);
            releaseFn(task);
        }
    }
    dlclose(security);
    return value;
}

NSArray<NSString *> *FDEntitledAppGroups(void) {
    id value = copyEntitlement(@"com.apple.security.application-groups");
    if ([value isKindOfClass:NSString.class]) return @[(NSString *)value];
    if ([value isKindOfClass:NSArray.class]) {
        NSMutableArray *out = [NSMutableArray array];
        for (id v in (NSArray *)value) if ([v isKindOfClass:NSString.class]) [out addObject:v];
        return out;
    }
    return @[];
}

NSString *FDResolvedAppGroup(void) {
    // Grants come from hotd0g now, which needs no App Group. Kept (nil) so the
    // engine's diagnostics still compile; sideloaders' rewritten group IDs no
    // longer matter because nothing depends on them.
    return nil;
}

#pragma mark - Public

// Only a sandbox denial (EPERM) means the token did not help; EACCES is ordinary
// file permissions, which a token never changes.
static BOOL grantOpens(NSString *path) {
    int fd = open(path.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) { close(fd); return YES; }
    return errno != EPERM;
}

// hotd0g's PhotosFileProvider traversal issues one subtree extension over the whole
// mobile tree, so it opens any path under it. hd_photos_grant consumes the scope
// itself; there is no per-handle release.
static int64_t tryTraversal(NSString *path) {
    NSDictionary *r = hd_photos_grant(path);
    if ([r[@"ok"] boolValue]) {
        if (grantOpens(path)) return 1; // synthetic handle; released by process exit
        DIAG(@"photos grant %@ opened path, but open() still denied (errno %d)\n", path, errno);
        return -8;
    }
    DIAG(@"photos grant %@ failed: state=%@ err=%@\n", path, r[@"state"], r[@"error"]);
    return -5;
}

// The fid= route only reaches the mobile tree on current iOS (fileproviderd refuses
// out-of-tree inodes with -1005), so this is a fallback kept for diagnostics.
static int64_t tryFid(NSString *path) {
    NSDictionary *r = hd_fid_grant(path);
    if ([r[@"ok"] boolValue]) {
        if (grantOpens(path)) return 1;
        return -8;
    }
    DIAG(@"fid grant %@ failed: stage=%@ detail=%@\n", path, r[@"stage"], r[@"detail"]);
    return -6;
}

int64_t FDGrantAccess(NSString *path, NSString **method) {
    DIAG(@"FDGrantAccess(%@) via hotd0g\n", path);
    int64_t handle = tryTraversal(path);
    if (handle > 0) {
        if (method) *method = @"hotd0g-photos";
        return handle;
    }
    handle = tryFid(path);
    if (handle > 0) {
        if (method) *method = @"hotd0g-fid";
        return handle;
    }
    if (method) *method = @"hotd0g";
    return -1;
}
