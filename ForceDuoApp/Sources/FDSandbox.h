#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Always nil since the hotd0g grant layer: hotd0g bookmarks need no App Group,
/// so sideloader-rewritten group IDs no longer matter. Kept for diagnostics.
NSString *_Nullable FDResolvedAppGroup(void);

/// Every App Group in this process's entitlements (may be empty).
NSArray<NSString *> *FDEntitledAppGroups(void);

/// Opens a sandbox extension for `path` through hotd0g (PhotosFileProvider
/// traversal first, LocalStorage fid= as fallback). Returns a handle >= 0 on
/// success. Grants are consumed process-wide; there is no per-handle release.
int64_t FDGrantAccess(NSString *path, NSString *_Nullable *_Nullable method);

NSString *FDLastGrantDiagnostic(void);

NS_ASSUME_NONNULL_END
