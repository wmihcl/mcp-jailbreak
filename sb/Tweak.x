//
//  MCPSpringBoard — helper tweak for mcp-jailbreak.
//  Runs inside SpringBoard (the only process where UIKit screen capture and
//  the AX UI tree work) and services requests written by the daemon.
//
//  request file : /var/tmp/mcp_ui.request   ("shot" | "tree" | "both")
//  output files : /var/tmp/mcp_shot.png, /var/tmp/mcp_screen.txt,
//                 /var/tmp/mcp_ui.done  (mtime = served time)
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <sys/stat.h>
#import <unistd.h>

static const char *kReq  = "/var/tmp/mcp_ui.request";
static const char *kShot = "/var/tmp/mcp_shot.png";
static const char *kTree = "/var/tmp/mcp_screen.txt";
static const char *kDone = "/var/tmp/mcp_ui.done";

typedef const void *AXRef;
typedef int32_t AXErr;
typedef AXRef (*CreateSysWideFn)(void);
typedef AXErr (*CopyAttrFn)(AXRef, CFStringRef, CFTypeRef *);

static CreateSysWideFn g_axSysWide = NULL;
static CopyAttrFn g_axCopy = NULL;
static BOOL g_axTried = NO;

static void ax_init(void) {
    if (g_axTried) return;
    g_axTried = YES;
    const char *paths[] = {
        "/System/Library/PrivateFrameworks/AccessibilityUtilities.framework/AccessibilityUtilities",
        "/System/Library/PrivateFrameworks/AXRuntime.framework/AXRuntime",
        "/usr/lib/libAccessibility.dylib", NULL };
    for (int i = 0; paths[i]; i++) {
        void *h = dlopen(paths[i], RTLD_NOW | RTLD_GLOBAL);
        if (!h) continue;
        if (!g_axSysWide) g_axSysWide = (CreateSysWideFn)dlsym(h, "AXUIElementCreateSystemWide");
        if (!g_axCopy) g_axCopy = (CopyAttrFn)dlsym(h, "AXUIElementCopyAttributeValue");
    }
    if (!g_axSysWide) g_axSysWide = (CreateSysWideFn)dlsym(RTLD_DEFAULT, "AXUIElementCreateSystemWide");
    if (!g_axCopy) g_axCopy = (CopyAttrFn)dlsym(RTLD_DEFAULT, "AXUIElementCopyAttributeValue");
}

static CFTypeRef ax_attr(AXRef el, CFStringRef name) {
    CFTypeRef v = NULL;
    if (!el || !g_axCopy) return NULL;
    if (g_axCopy(el, name, &v) != 0) return NULL;
    return v;
}

static void ax_walk(AXRef el, int depth, NSMutableString *out, int *count) {
    if (!el || depth > 10 || *count > 500) return;
    (*count)++;
    NSString *role  = CFBridgingRelease(ax_attr(el, CFSTR("AXRole")));
    NSString *label = CFBridgingRelease(ax_attr(el, CFSTR("AXLabel")));
    CFTypeRef vv    = ax_attr(el, CFSTR("AXValue"));
    NSString *value = vv ? [[(__bridge id)vv description] copy] : nil;
    if (vv) CFRelease(vv);
    if (role.length || label.length || value.length) {
        NSMutableString *line = [NSMutableString string];
        for (int i = 0; i < depth; i++) [line appendString:@"  "];
        if (role.length) [line appendFormat:@"%@", role];
        if (label.length) [line appendFormat:@" label=\"%@\"", label];
        if (value.length && value.length < 200) [line appendFormat:@" value=\"%@\"", value];
        [out appendFormat:@"%@\n", line];
    }
    CFArrayRef kids = (CFArrayRef)ax_attr(el, CFSTR("AXChildren"));
    if (kids && CFGetTypeID(kids) == CFArrayGetTypeID()) {
        CFIndex n = CFArrayGetCount(kids);
        for (CFIndex i = 0; i < n && *count <= 500; i++) {
            ax_walk(CFArrayGetValueAtIndex(kids, i), depth + 1, out, count);
        }
    }
    if (kids) CFRelease(kids);
}

static NSString *ax_tree(void) {
    ax_init();
    if (!g_axSysWide) return @"AXUIElementCreateSystemWide unavailable";
    AXRef sw = g_axSysWide();
    if (!sw) return @"AXUIElementCreateSystemWide returned NULL";
    AXRef app = (AXRef)ax_attr(sw, CFSTR("AXFocusedApplication"));
    if (!app) { CFRelease(sw); return @"AXFocusedApplication = NULL"; }
    NSMutableString *out = [NSMutableString string];
    int count = 0;
    ax_walk(app, 0, out, &count);
    CFRelease(app); CFRelease(sw);
    return out.length ? out : @"(empty UI tree)";
}

static NSData *take_shot(void) {
    typedef UIImage *(*ScreenUIFn)(void);
    ScreenUIFn fn = (ScreenUIFn)dlsym(RTLD_DEFAULT, "_UICreateScreenUIImage");
    if (!fn) {
        void *uh = dlopen("/System/Library/Frameworks/UIKit.framework/UIKit", RTLD_NOW | RTLD_GLOBAL);
        fn = uh ? (ScreenUIFn)dlsym(uh, "_UICreateScreenUIImage") : NULL;
    }
    if (!fn) return nil;
    UIImage *img = fn();
    if (!img) return nil;
    return UIImagePNGRepresentation(img);
}

static void handle(NSString *mode) {
    if ([mode containsString:@"shot"]) {
        NSData *png = take_shot();
        if (png.length) [png writeToFile:[NSString stringWithUTF8String:kShot] atomically:YES];
    }
    if ([mode containsString:@"tree"]) {
        NSString *t = ax_tree();
        [t writeToFile:[NSString stringWithUTF8String:kTree] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
    NSData *d = [NSData dataWithBytes:"1" length:1];
    [d writeToFile:[NSString stringWithUTF8String:kDone] atomically:YES];
}

__attribute__((constructor)) static void mcpsb_init(void) {
    @autoreleasepool {
        [@"1" writeToFile:@"/var/tmp/mcp_sb_beacon" atomically:YES encoding:NSUTF8StringEncoding error:nil];
        dispatch_queue_t q = dispatch_queue_create("com.mcpjailbreak.sb", DISPATCH_QUEUE_SERIAL);
        dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q);
        dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 500 * NSEC_PER_MSEC),
                                  300 * NSEC_PER_MSEC, 100 * NSEC_PER_MSEC);
        __block time_t last = 0;
        dispatch_source_set_event_handler(timer, ^{
            @autoreleasepool {
                struct stat st;
                if (stat(kReq, &st) != 0) return;
                if (st.st_mtime == last) return;
                last = st.st_mtime;
                NSString *mode = [NSString stringWithContentsOfFile:[NSString stringWithUTF8String:kReq]
                                                           encoding:NSUTF8StringEncoding error:nil];
                dispatch_async(dispatch_get_main_queue(), ^{ handle(mode ?: @""); });
            }
        });
        dispatch_resume(timer);
    }
}

// keep the constructor symbol alive for the linker
void *mcpsb_keep(void) { return (void *)&mcpsb_init; }
