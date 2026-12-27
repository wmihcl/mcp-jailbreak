//
//  mcpjailbreakd — MCP server for jailbroken iOS with root (SSH-equivalent) access.
//
//  HTTP + JSON-RPC 2.0 (Streamable HTTP):  POST /mcp   GET /health
//  Default port 8090 (override: --port N or plist key "port").
//  Optional auth: plist key "token" -> header  Authorization: Bearer <token>
//
//  Runs as a LaunchDaemon (root). Tools:
//    run_command, read_file, write_file, list_dir, install_deb, remove_package,
//    launch_app, open_url, respring, device_info
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <pthread.h>
#include <time.h>
#include <errno.h>
#include <string.h>
#include <dlfcn.h>
#include <mach/mach_time.h>
#include "iohid_private.h"

static const char *kMJVersion = "0.5.1";
static const char *kMJPlist   = "/var/mobile/Library/Preferences/com.mcpjailbreak.plist";
static int         gPort      = 8090;
#ifndef MJ_DEFAULT_BIND
#define MJ_DEFAULT_BIND "127.0.0.1"
#endif
static NSString   *gBind      = @MJ_DEFAULT_BIND;   // LAN build: -DMJ_DEFAULT_BIND="0.0.0.0"
static NSString   *gToken     = nil;

#pragma mark - helpers

static void mj_write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n <= 0) {
            if (errno == EINTR) continue;
            break;
        }
        p += n; len -= (size_t)n;
    }
}

// Rootless jailbreaks keep sh in /var/jb/bin/sh, there is no /bin/sh.
static const char *mj_shell_path(void) {
    static const char *cands[] = {"/bin/sh", "/var/jb/bin/sh", "/var/jb/usr/bin/dash",
                                  "/var/jb/usr/bin/bash", "/usr/bin/sh", NULL};
    for (int i = 0; cands[i]; i++) if (access(cands[i], X_OK) == 0) return cands[i];
    return "/bin/sh";
}

static NSString *mj_escape_sh(NSString *s) {
    return [s stringByReplacingOccurrencesOfString:@"'" withString:@"'\\''"];
}

// Run /bin/sh -c, capture stdout+stderr, enforce a timeout. Returns combined output.
static NSString *mj_run_shell(NSString *cmd, int timeoutSec, int *exitCode) {
    if (exitCode) *exitCode = -1;
    if (timeoutSec <= 0) timeoutSec = 10;
    if (timeoutSec > 300) timeoutSec = 300;

    int pfd[2];
    if (pipe(pfd) != 0) return @"pipe() failed";

    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return @"fork() failed"; }
    if (pid == 0) {
        dup2(pfd[1], STDOUT_FILENO);
        dup2(pfd[1], STDERR_FILENO);
        close(pfd[0]); close(pfd[1]);
        setenv("PATH", "/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:/usr/bin:/bin:/usr/sbin:/sbin", 1);
        execl(mj_shell_path(), "sh", "-c", cmd.UTF8String, (char *)NULL);
        _exit(127);
    }
    close(pfd[1]);
    fcntl(pfd[0], F_SETFL, O_NONBLOCK);

    NSMutableData *out = [NSMutableData data];
    time_t deadline = time(NULL) + timeoutSec;
    int status = 0;
    BOOL exited = NO;
    char buf[8192];

    while (1) {
        for (;;) {
            ssize_t n = read(pfd[0], buf, sizeof(buf));
            if (n > 0) {
                if (out.length < 1024 * 1024) [out appendBytes:buf length:(NSUInteger)n];
            } else break;
        }
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) { exited = YES; break; }
        if (time(NULL) >= deadline) break;
        usleep(30000);
    }
    // final drain
    for (;;) {
        ssize_t n = read(pfd[0], buf, sizeof(buf));
        if (n > 0) { if (out.length < 1024 * 1024) [out appendBytes:buf length:(NSUInteger)n]; } else break;
    }
    close(pfd[0]);

    if (!exited) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        [out appendData:[@"\n[timeout]" dataUsingEncoding:NSUTF8StringEncoding]];
    } else if (exitCode) {
        *exitCode = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    }
    NSString *s = [[NSString alloc] initWithData:out encoding:NSUTF8StringEncoding];
    return s ?: @"";
}

static id mj_json(NSData *d) {
    if (!d.length) return nil;
    return [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
}

static NSData *mj_json_data(id obj) {
    if (!obj) return nil;
    return [NSJSONSerialization dataWithJSONObject:obj options:0 error:nil];
}

static void mj_send_http(int fd, int code, const char *ctype, NSData *body) {
    const char *status = "200 OK";
    if (code == 400) status = "400 Bad Request";
    else if (code == 401) status = "401 Unauthorized";
    else if (code == 404) status = "404 Not Found";
    else if (code == 405) status = "405 Method Not Allowed";
    else if (code == 500) status = "500 Internal Server Error";
    else if (code == 202) status = "202 Accepted";

    char head[512];
    int n = snprintf(head, sizeof(head),
                     "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %lu\r\n"
                     "Connection: close\r\nAccess-Control-Allow-Origin: *\r\n\r\n",
                     status, ctype, (unsigned long)(body ? body.length : 0));
    mj_write_all(fd, head, (size_t)n);
    if (body.length) mj_write_all(fd, body.bytes, body.length);
}

static void mj_send_json(int fd, int code, id obj) {
    NSData *d = mj_json_data(obj);
    if (!d) d = [@"{}" dataUsingEncoding:NSUTF8StringEncoding];
    mj_send_http(fd, code, "application/json", d);
}

static NSString *mj_text_result(NSString *text, BOOL isError) {
    NSDictionary *r = @{ @"content": @[ @{ @"type": @"text", @"text": text ?: @"" } ],
                         @"isError": @(isError) };
    NSData *d = mj_json_data(r);
    return [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
}


#pragma mark - HID touch (tap / swipe)

static IOHIDEventSystemClientRef g_hid = NULL;
static CGFloat g_scrW = 414.0, g_scrH = 896.0;

@protocol MJHIDScreenSpace <NSObject>
@property (nonatomic, readonly) CGRect bounds;
@end

static void mj_hid_init(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        g_hid = IOHIDEventSystemClientCreate(kCFAllocatorDefault);
        Class sc = NSClassFromString(@"UIScreen");
        if (!sc) { dlopen("/System/Library/Frameworks/UIKit.framework/UIKit", RTLD_NOW | RTLD_GLOBAL); sc = NSClassFromString(@"UIScreen"); }
        if (sc) {
            @try {
                id screen = ((id (*)(id, SEL))objc_msgSend)(sc, sel_registerName("mainScreen"));
                if ([screen respondsToSelector:sel_registerName("fixedCoordinateSpace")]) {
                    id<MJHIDScreenSpace> cs = ((id (*)(id, SEL))objc_msgSend)(screen, sel_registerName("fixedCoordinateSpace"));
                    CGRect r = cs.bounds;
                    if (r.size.width > 10 && r.size.height > 10) { g_scrW = r.size.width; g_scrH = r.size.height; }
                }
            } @catch (NSException *e) { }
        }
        fprintf(stderr, "hid: client %p screen %.0fx%.0f\n", g_hid, g_scrW, g_scrH);
    });
}

static void mj_touch_phase(CGFloat x, CGFloat y, int phase, int index) {
    if (!g_hid) return;
    double nx = x / g_scrW, ny = y / g_scrH;
    uint32_t mask = 0; Boolean range = YES, touch = YES;
    if (phase == 0) { mask = kIOHIDDigitizerEventRange | kIOHIDDigitizerEventTouch; }
    else if (phase == 1) { mask = kIOHIDDigitizerEventPosition; }
    else { mask = kIOHIDDigitizerEventTouch; range = NO; touch = NO; }

    IOHIDEventRef parent = IOHIDEventCreateDigitizerEvent(kCFAllocatorDefault, mach_absolute_time(),
        kIOHIDDigitizerTransducerTypeHand, 99, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (!parent) return;
    IOHIDEventSetIntegerValue(parent, 0xB0019, 1);
    IOHIDEventSetIntegerValue(parent, 0x4, 1);

    IOHIDEventRef child = IOHIDEventCreateDigitizerFingerEvent(kCFAllocatorDefault, mach_absolute_time(),
        (uint32_t)index, 3, mask, nx, ny, 0, 0, 0, range, touch, 0);
    if (child) {
        IOHIDEventSetFloatValue(child, 0xB0014, 0.04f);
        IOHIDEventSetFloatValue(child, 0xB0015, 0.04f);
        IOHIDEventAppendEvent(parent, child, 0);
        CFRelease(child);
    }
    IOHIDEventSetIntegerValue(parent, 0xB0007, 0x23);
    IOHIDEventSetIntegerValue(parent, 0xB0008, 0x1);
    IOHIDEventSetIntegerValue(parent, 0xB0009, 0x1);
    IOHIDEventSetSenderID(parent, 0x8000000817319372ULL);
    IOHIDEventSystemClientDispatchEvent(g_hid, parent);
    CFRelease(parent);
}

static void mj_tap(CGFloat x, CGFloat y) {
    mj_hid_init();
    mj_touch_phase(x, y, 0, 1); usleep(20000);
    mj_touch_phase(x, y, 1, 1); usleep(20000);
    mj_touch_phase(x, y, 2, 1);
}

static void mj_swipe(CGFloat x1, CGFloat y1, CGFloat x2, CGFloat y2, int steps) {
    mj_hid_init();
    if (steps < 2) steps = 2;
    mj_touch_phase(x1, y1, 0, 1);
    for (int i = 1; i <= steps; i++) {
        double t = (double)i / steps;
        mj_touch_phase(x1 + (x2 - x1) * t, y1 + (y2 - y1) * t, 1, 1);
        usleep(12000);
    }
    mj_touch_phase(x2, y2, 2, 1);
}



#pragma mark - screenshot

static NSData *mj_take_screenshot(int *outW, int *outH) {
    void *uh = dlopen("/System/Library/Frameworks/UIKit.framework/UIKit", RTLD_NOW | RTLD_GLOBAL);
    // 1) _UICreateScreenUIImage (works in SpringBoard / daemons on iOS 15-18)
    typedef UIImage *(*ScreenUIFn)(void);
    ScreenUIFn fn1 = uh ? (ScreenUIFn)dlsym(uh, "_UICreateScreenUIImage") : NULL;
    if (!fn1) fn1 = (ScreenUIFn)dlsym(RTLD_DEFAULT, "_UICreateScreenUIImage");
    if (fn1) {
        UIImage *img = fn1();
        if (img) {
            NSData *d = UIImagePNGRepresentation(img);
            if (outW) *outW = (int)(img.size.width * img.scale);
            if (outH) *outH = (int)(img.size.height * img.scale);
            if (d.length) return d;
        }
    }
    // 1b) CARenderServerCaptureDisplay (QuartzCore) — render server capture
    {
        typedef CGImageRef (*RenderCaptureFn)(uint32_t, CFStringRef, CFDictionaryRef);
        void *qc = dlopen("/System/Library/Frameworks/QuartzCore.framework/QuartzCore", RTLD_LAZY);
        RenderCaptureFn cap = qc ? (RenderCaptureFn)dlsym(qc, "CARenderServerCaptureDisplay") : NULL;
        if (cap) {
            const char *names[] = {"LCD", "Main", NULL};
            for (int i = 0; names[i]; i++) {
                CGImageRef cg = cap(0, CFStringCreateWithCString(kCFAllocatorDefault, names[i], kCFStringEncodingUTF8), NULL);
                if (cg) {
                    NSData *d = nil;
                    @try {
                        UIImage *im = [UIImage imageWithCGImage:cg];
                        d = UIImagePNGRepresentation(im);
                        if (outW) *outW = (int)CGImageGetWidth(cg);
                        if (outH) *outH = (int)CGImageGetHeight(cg);
                    } @catch (NSException *e) { d = nil; }
                    CGImageRelease(cg);
                    if (d.length) return d;
                }
            }
        }
    }
    // 2) UICreateScreenImage
    typedef CGImageRef (*CreateScreenImageFn)(void);
    CreateScreenImageFn fn2 = uh ? (CreateScreenImageFn)dlsym(uh, "UICreateScreenImage") : NULL;
    if (!fn2) fn2 = (CreateScreenImageFn)dlsym(RTLD_DEFAULT, "UICreateScreenImage");
    if (fn2) {
        CGImageRef img = fn2();
        if (img) {
            NSData *d = nil;
            @try {
                UIImage *im = [UIImage imageWithCGImage:img];
                d = UIImagePNGRepresentation(im);
                if (outW) *outW = (int)CGImageGetWidth(img);
                if (outH) *outH = (int)CGImageGetHeight(img);
            } @catch (NSException *e) { d = nil; }
            CGImageRelease(img);
            if (d.length) return d;
        }
    }
    fprintf(stderr, "screenshot: no usable API (fn1=%p fn2=%p)\n", fn1, fn2);
    return nil;
}


#define MSSLog(fmt, ...) do { fprintf(stderr, "%s\n", [[NSString stringWithFormat:fmt, ##__VA_ARGS__] UTF8String]); } while (0)


#pragma mark - text input (HID keyboard)

static void mj_keyboard_event(uint32_t usage, BOOL down) {
    if (!g_hid) { mj_hid_init(); }
    if (!g_hid) return;
    IOHIDEventRef ev = IOHIDEventCreateKeyboardEvent(kCFAllocatorDefault, mach_absolute_time(),
                                                     0x07 /*keyboard page*/, usage, down, 0);
    if (!ev) return;
    IOHIDEventSetSenderID(ev, 0x8000000817319372ULL);
    IOHIDEventSystemClientDispatchEvent(g_hid, ev);
    CFRelease(ev);
}

static BOOL mj_kbd_usage(unichar c, uint32_t *usage, BOOL *shift) {
    *shift = NO;
    if (c >= 'a' && c <= 'z') { *usage = 0x04 + (c - 'a'); return YES; }
    if (c >= 'A' && c <= 'Z') { *usage = 0x04 + (c - 'A'); *shift = YES; return YES; }
    if (c >= '1' && c <= '9') { *usage = 0x1E + (c - '1'); return YES; }
    switch (c) {
        case '0': *usage = 0x27; return YES;
        case ' ': *usage = 0x2C; return YES;
        case '\n': *usage = 0x28; return YES;
        case '\t': *usage = 0x2B; return YES;
        case '-': *usage = 0x2D; return YES;
        case '_': *usage = 0x2D; *shift = YES; return YES;
        case '=': *usage = 0x2E; return YES;
        case '+': *usage = 0x2E; *shift = YES; return YES;
        case '[': *usage = 0x2F; return YES;
        case '{': *usage = 0x2F; *shift = YES; return YES;
        case ']': *usage = 0x30; return YES;
        case '}': *usage = 0x30; *shift = YES; return YES;
        case '\\': *usage = 0x31; return YES;
        case '|': *usage = 0x31; *shift = YES; return YES;
        case ';': *usage = 0x33; return YES;
        case ':': *usage = 0x33; *shift = YES; return YES;
        case '\'': *usage = 0x34; return YES;
        case '"': *usage = 0x34; *shift = YES; return YES;
        case '`': *usage = 0x35; return YES;
        case '~': *usage = 0x35; *shift = YES; return YES;
        case ',': *usage = 0x36; return YES;
        case '<': *usage = 0x36; *shift = YES; return YES;
        case '.': *usage = 0x37; return YES;
        case '>': *usage = 0x37; *shift = YES; return YES;
        case '/': *usage = 0x38; return YES;
        case '?': *usage = 0x38; *shift = YES; return YES;
        case '!': *usage = 0x1E; *shift = YES; return YES;
        case '@': *usage = 0x1F; *shift = YES; return YES;
        case '#': *usage = 0x20; *shift = YES; return YES;
        case '$': *usage = 0x21; *shift = YES; return YES;
        case '%': *usage = 0x22; *shift = YES; return YES;
        case '^': *usage = 0x23; *shift = YES; return YES;
        case '&': *usage = 0x24; *shift = YES; return YES;
        case '*': *usage = 0x25; *shift = YES; return YES;
        case '(': *usage = 0x26; *shift = YES; return YES;
        case ')': *usage = 0x27; *shift = YES; return YES;
    }
    return NO;
}

static int mj_type_text(NSString *text) {
    mj_hid_init();
    int typed = 0;
    NSUInteger len = text.length;
    unichar *buf = malloc(sizeof(unichar) * (len ? len : 1));
    [text getCharacters:buf range:NSMakeRange(0, len)];
    for (NSUInteger i = 0; i < len; i++) {
        uint32_t usage = 0; BOOL shift = NO;
        if (!mj_kbd_usage(buf[i], &usage, &shift)) continue;
        if (shift) { mj_keyboard_event(0xE1, true); usleep(4000); }
        mj_keyboard_event(usage, true); usleep(8000);
        mj_keyboard_event(usage, false); usleep(8000);
        if (shift) { mj_keyboard_event(0xE1, false); usleep(4000); }
        typed++;
        usleep(6000);
    }
    free(buf);
    return typed;
}

#pragma mark - scripts

static NSString *mj_scripts_dir(void) {
    return @"/var/mobile/Library/MCPJailbreak/scripts";
}
static NSString *mj_recording_path(void) { return @"/var/mobile/Library/MCPJailbreak/recording.json"; }

static void mj_record_step(NSDictionary *step) {
    NSString *rec = mj_recording_path();
    NSData *d = [NSData dataWithContentsOfFile:rec];
    if (!d) return;   // not recording
    NSMutableDictionary *r = [[NSJSONSerialization JSONObjectWithData:d options:0 error:nil] mutableCopy];
    if (![r isKindOfClass:[NSMutableDictionary class]]) return;
    NSMutableArray *steps = [r[@"steps"] mutableCopy] ?: [NSMutableArray array];
    NSMutableDictionary *st = [step mutableCopy];
    NSNumber *last = r[@"last_ts"];
    double now = CFAbsoluteTimeGetCurrent();
    if ([last isKindOfClass:[NSNumber class]]) {
        int dms = (int)((now - last.doubleValue) * 1000.0);
        if (dms > 40) st[@"delay"] = @(MIN(dms, 5000));
    }
    r[@"last_ts"] = @(now);
    [steps addObject:st];
    r[@"steps"] = steps;
    NSData *out = [NSJSONSerialization dataWithJSONObject:r options:0 error:nil];
    if (out) [out writeToFile:rec atomically:YES];
}

static NSString *mj_subst(NSString *s, NSDictionary *vars) {
    if (!vars.count || !s.length) return s;
    NSMutableString *m = [s mutableCopy];
    for (NSString *k in vars) {
        NSString *tok = [NSString stringWithFormat:@"{{%@}}", k];
        id v = vars[k];
        if ([v isKindOfClass:[NSString class]]) [m replaceOccurrencesOfString:tok withString:v options:0 range:NSMakeRange(0, m.length)];
    }
    return m;
}

static NSString *mj_script_path(NSString *name) {
    NSString *safe = [[name lastPathComponent] stringByReplacingOccurrencesOfString:@"/" withString:@"_"];
    if (![safe hasSuffix:@".json"]) safe = [safe stringByAppendingString:@".json"];
    return [mj_scripts_dir() stringByAppendingPathComponent:safe];
}

static NSString *mj_script_run(NSString *name, NSDictionary *vars) {
    NSData *d = [NSData dataWithContentsOfFile:mj_script_path(name) ?: @""];
    if (!d) return [NSString stringWithFormat:@"script not found: %@", name];
    id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
    NSArray *steps = [obj isKindOfClass:[NSArray class]] ? obj : obj[@"steps"];
    if (![steps isKindOfClass:[NSArray class]]) return @"bad script format (expected steps array)";
    NSMutableString *log = [NSMutableString string];
    for (NSUInteger i = 0; i < steps.count; i++) {
        NSDictionary *st = [steps objectAtIndex:i];
        if (![st isKindOfClass:[NSDictionary class]]) continue;
        int delay = [st[@"delay"] intValue];
        if (delay > 0) usleep((useconds_t)delay * 1000);
        NSString *t = st[@"type"] ?: @"";
        if ([t isEqualToString:@"sleep"]) {
            usleep((useconds_t)([st[@"ms"] intValue]) * 1000);
        } else if ([t isEqualToString:@"tap"]) {
            mj_tap([st[@"x"] doubleValue], [st[@"y"] doubleValue]);
        } else if ([t isEqualToString:@"swipe"]) {
            mj_swipe([st[@"x1"] doubleValue], [st[@"y1"] doubleValue],
                     [st[@"x2"] doubleValue], [st[@"y2"] doubleValue], [st[@"steps"] intValue] ?: 20);
        } else if ([t isEqualToString:@"text"]) {
            NSString *txt = mj_subst(st[@"text"] ?: @"", vars);
            mj_type_text(txt);
        } else if ([t isEqualToString:@"launch"]) {
            NSString *bid = mj_subst(st[@"bundle_id"] ?: @"", vars);
            int ec = 0; mj_run_shell([NSString stringWithFormat:@"uiopen --bundleid '%@'", mj_escape_sh(bid)], 15, &ec);
        } else if ([t isEqualToString:@"open_url"]) {
            NSString *u = mj_subst(st[@"url"] ?: @"", vars);
            int ec = 0; mj_run_shell([NSString stringWithFormat:@"uiopen --url '%@'", mj_escape_sh(u)], 15, &ec);
        } else if ([t isEqualToString:@"run_command"]) {
            NSString *cmd = mj_subst(st[@"command"] ?: @"", vars);
            int ec = 0; NSString *o = mj_run_shell(cmd, [st[@"timeout"] intValue] ?: 15, &ec);
            [log appendFormat:@"[%lu] cmd exit=%d: %@\n", (unsigned long)i, ec, [o stringByTrimmingCharactersInSet:[NSCharacterSet newlineCharacterSet]].length > 200 ? [o substringToIndex:MIN((NSUInteger)200, o.length)] : o];
        } else {
            [log appendFormat:@"[%lu] unknown step type: %@\n", (unsigned long)i, t];
        }
        usleep(40000);
    }
    return [NSString stringWithFormat:@"script %@ done (%lu steps)\n%@", name, (unsigned long)steps.count, log];
}


#pragma mark - SpringBoard helper bridge (MCPSpringBoard tweak)

static NSString *const kMJReq  = @"/var/tmp/mcp_ui.request";
static NSString *const kMJShot = @"/var/tmp/mcp_shot.png";
static NSString *const kMJTree = @"/var/tmp/mcp_screen.txt";
static NSString *const kMJDone = @"/var/tmp/mcp_ui.done";

/// Write request and wait up to ~2s for the SpringBoard helper to serve it.
static BOOL mj_sb_request(NSString *mode) {
    time_t t0 = time(NULL);
    [mode writeToFile:kMJReq atomically:YES encoding:NSUTF8StringEncoding error:nil];
    for (int i = 0; i < 25; i++) {
        usleep(80000);
        struct stat st;
        if (stat(kMJDone.fileSystemRepresentation, &st) == 0 && st.st_mtime >= t0) return YES;
    }
    return NO;
}

static NSData *mj_sb_shot(void) {
    if (!mj_sb_request(@"shot")) return nil;
    NSData *d = [NSData dataWithContentsOfFile:kMJShot];
    return d.length ? d : nil;
}

static NSString *mj_sb_tree(void) {
    if (!mj_sb_request(@"tree")) return nil;
    NSString *t = [NSString stringWithContentsOfFile:kMJTree encoding:NSUTF8StringEncoding error:nil];
    return t.length ? t : nil;
}

#pragma mark - accessibility: screen as text

typedef const void *MJAxRef;
typedef int32_t MJAxError;
typedef MJAxRef (*MJCreateSystemWideFn)(void);
typedef MJAxError (*MJCopyAttrFn)(MJAxRef, CFStringRef, CFTypeRef *);
typedef MJAxError (*MJCopyNamesFn)(MJAxRef, CFArrayRef *);

static MJCreateSystemWideFn g_axSystemWide = NULL;
static MJCopyAttrFn g_axCopyAttr = NULL;
static MJCopyNamesFn g_axCopyNames = NULL;
static BOOL g_axTried = NO;

static void mj_ax_init(void) {
    if (g_axTried) return;
    g_axTried = YES;
    const char *paths[] = {
        "/System/Library/PrivateFrameworks/AccessibilityUtilities.framework/AccessibilityUtilities",
        "/System/Library/PrivateFrameworks/AXRuntime.framework/AXRuntime",
        "/usr/lib/libAccessibility.dylib",
        NULL
    };
    for (int i = 0; paths[i]; i++) {
        void *h = dlopen(paths[i], RTLD_NOW | RTLD_GLOBAL);
        if (!h) continue;
        if (!g_axSystemWide) g_axSystemWide = (MJCreateSystemWideFn)dlsym(h, "AXUIElementCreateSystemWide");
        if (!g_axCopyAttr) g_axCopyAttr = (MJCopyAttrFn)dlsym(h, "AXUIElementCopyAttributeValue");
        if (!g_axCopyNames) g_axCopyNames = (MJCopyNamesFn)dlsym(h, "AXUIElementCopyAttributeNames");
    }
    if (!g_axSystemWide) g_axSystemWide = (MJCreateSystemWideFn)dlsym(RTLD_DEFAULT, "AXUIElementCreateSystemWide");
    if (!g_axCopyAttr) g_axCopyAttr = (MJCopyAttrFn)dlsym(RTLD_DEFAULT, "AXUIElementCopyAttributeValue");
    fprintf(stderr, "ax: systemWide=%p copyAttr=%p\n", g_axSystemWide, g_axCopyAttr);
}

static CFTypeRef mj_ax_attr(MJAxRef el, CFStringRef name) {
    CFTypeRef v = NULL;
    if (!el || !g_axCopyAttr) return NULL;
    if (g_axCopyAttr(el, name, &v) != 0) return NULL;
    return v;
}

static void mj_ax_walk(MJAxRef el, int depth, NSMutableString *out, int *count) {
    if (!el || depth > 10 || *count > 400) return;
    (*count)++;

    NSString *role  = CFBridgingRelease(mj_ax_attr(el, CFSTR("AXRole")));
    NSString *label = CFBridgingRelease(mj_ax_attr(el, CFSTR("AXLabel")));
    CFTypeRef vv    = mj_ax_attr(el, CFSTR("AXValue"));
    NSString *value = vv ? [[(__bridge id)vv description] copy] : nil;
    if (vv) CFRelease(vv);

    if (role.length || label.length || value.length) {
        NSMutableString *line = [NSMutableString string];
        for (int i = 0; i < depth; i++) [line appendString:@"  "];
        if (role.length) [line appendFormat:@"%@", role];
        if (label.length) [line appendFormat:@" label=\"%@\"", label];
        if (value.length && value.length < 200) [line appendFormat:@" value=\"%@\"", value];
        [out appendString:line];
        [out appendString:@"\n"];
    }

    CFArrayRef kids = (CFArrayRef)mj_ax_attr(el, CFSTR("AXChildren"));
    if (kids && CFGetTypeID(kids) == CFArrayGetTypeID()) {
        CFIndex n = CFArrayGetCount(kids);
        for (CFIndex i = 0; i < n && *count <= 400; i++) {
            MJAxRef child = CFArrayGetValueAtIndex(kids, i);
            mj_ax_walk(child, depth + 1, out, count);
        }
    }
    if (kids) CFRelease(kids);
}

static NSString *mj_screen_text(void) {
    NSString *sbText = mj_sb_tree();
    if (sbText.length) return sbText;
    mj_ax_init();
    if (!g_axSystemWide) return @"accessibility API unavailable (AXUIElementCreateSystemWide not found)";
    MJAxRef sw = g_axSystemWide();
    if (!sw) return @"AXUIElementCreateSystemWide returned NULL";
    CFTypeRef appv = NULL;
    MJAxError err = g_axCopyAttr ? g_axCopyAttr(sw, CFSTR("AXFocusedApplication"), &appv) : -1;
    MSSLog(@"ax: focusedApplication err=%d value=%p", (int)err, appv);
    MJAxRef app = (MJAxRef)appv;
    if (!app) {
        NSMutableString *diag = [NSMutableString stringWithFormat:@"AXFocusedApplication=NULL (err=%d)", (int)err];
        if (g_axCopyNames) {
            CFArrayRef names = NULL;
            MJAxError e2 = g_axCopyNames(sw, &names);
            if (names) {
                [diag appendFormat:@" attrs(err=%d)=%@", (int)e2, names];
                CFRelease(names);
            } else {
                [diag appendFormat:@" attrNames err=%d", (int)e2];
            }
        }
        CFRelease(sw);
        return diag;
    }
    NSMutableString *out = [NSMutableString string];
    int count = 0;
    mj_ax_walk(app, 0, out, &count);
    CFRelease(app);
    CFRelease(sw);
    if (!out.length) return @"(empty UI tree)";
    return out;
}

#pragma mark - tools

static NSArray *mj_tools(void) {
    return @[
      @{ @"name": @"run_command",
         @"description": @"Run a shell command as root on the device (like SSH). Returns stdout+stderr and exit code.",
         @"inputSchema": @{ @"type": @"object",
                            @"properties": @{ @"command": @{@"type": @"string"},
                                             @"timeout": @{@"type": @"integer", @"description": @"seconds, default 10, max 300"} },
                            @"required": @[@"command"] } },
      @{ @"name": @"read_file",
         @"description": @"Read a file from the device. Text -> utf8, binary -> base64.",
         @"inputSchema": @{ @"type": @"object",
                            @"properties": @{ @"path": @{@"type": @"string"},
                                             @"encoding": @{@"type": @"string", @"enum": @[@"utf8", @"base64"]} },
                            @"required": @[@"path"] } },
      @{ @"name": @"write_file",
         @"description": @"Write a file on the device (utf8 or base64 content). Creates parent dirs.",
         @"inputSchema": @{ @"type": @"object",
                            @"properties": @{ @"path": @{@"type": @"string"},
                                             @"content": @{@"type": @"string"},
                                             @"encoding": @{@"type": @"string", @"enum": @[@"utf8", @"base64"]} },
                            @"required": @[@"path", @"content"] } },
      @{ @"name": @"list_dir",
         @"description": @"List a directory on the device.",
         @"inputSchema": @{ @"type": @"object",
                            @"properties": @{ @"path": @{@"type": @"string"} },
                            @"required": @[@"path"] } },
      @{ @"name": @"install_deb",
         @"description": @"Install a .deb package with dpkg -i.",
         @"inputSchema": @{ @"type": @"object",
                            @"properties": @{ @"path": @{@"type": @"string"} },
                            @"required": @[@"path"] } },
      @{ @"name": @"remove_package",
         @"description": @"Remove an installed package: dpkg -r <package-id>.",
         @"inputSchema": @{ @"type": @"object",
                            @"properties": @{ @"id": @{@"type": @"string"} },
                            @"required": @[@"id"] } },
      @{ @"name": @"launch_app",
         @"description": @"Launch an app by bundle id (uiopen).",
         @"inputSchema": @{ @"type": @"object",
                            @"properties": @{ @"bundle_id": @{@"type": @"string"} },
                            @"required": @[@"bundle_id"] } },
      @{ @"name": @"open_url",
         @"description": @"Open a URL / URL scheme on the device (uiopen).",
         @"inputSchema": @{ @"type": @"object",
                            @"properties": @{ @"url": @{@"type": @"string"} },
                            @"required": @[@"url"] } },
      @{ @"name": @"tap",
         @"description": @"Tap the screen at point (x, y) in points (e.g. 195,410).",
         @"inputSchema": @{ @"type": @"object",
                            @"properties": @{ @"x": @{@"type": @"number"}, @"y": @{@"type": @"number"} },
                            @"required": @[@"x", @"y"] } },
      @{ @"name": @"swipe",
         @"description": @"Swipe from (x1,y1) to (x2,y2) in points.",
         @"inputSchema": @{ @"type": @"object",
                            @"properties": @{ @"x1": @{@"type": @"number"}, @"y1": @{@"type": @"number"},
                                             @"x2": @{@"type": @"number"}, @"y2": @{@"type": @"number"},
                                             @"steps": @{@"type": @"integer"} },
                            @"required": @[@"x1", @"y1", @"x2", @"y2"] } },
      @{ @"name": @"type_text",
         @"description": @"Type ASCII text via HID keyboard events into the focused field.",
         @"inputSchema": @{ @"type": @"object", @"properties": @{ @"text": @{@"type": @"string"} }, @"required": @[@"text"] } },
      @{ @"name": @"script_record_start",
         @"description": @"Start recording a script: following tap/swipe/type_text/launch/open_url calls are appended to the script.",
         @"inputSchema": @{ @"type": @"object", @"properties": @{ @"name": @{@"type": @"string"} }, @"required": @[@"name"] } },
      @{ @"name": @"script_record_stop",
         @"description": @"Stop recording and save the script as /var/mobile/Library/MCPJailbreak/scripts/<name>.json",
         @"inputSchema": @{ @"type": @"object", @"properties": @{} } },
      @{ @"name": @"script_list",
         @"description": @"List saved MCP scripts.",
         @"inputSchema": @{ @"type": @"object", @"properties": @{} } },
      @{ @"name": @"script_get",
         @"description": @"Return a saved script JSON by name.",
         @"inputSchema": @{ @"type": @"object", @"properties": @{ @"name": @{@"type": @"string"} }, @"required": @[@"name"] } },
      @{ @"name": @"script_delete",
         @"description": @"Delete a saved script by name.",
         @"inputSchema": @{ @"type": @"object", @"properties": @{ @"name": @{@"type": @"string"} }, @"required": @[@"name"] } },
      @{ @"name": @"script_save",
         @"description": @"Save a script from a steps array (JSON). Step types: tap{ x,y }, swipe{x1,y1,x2,y2}, text{text}, sleep{ms}, launch{bundle_id}, open_url{url}, run_command{command}, each may have delay(ms). {{var}} placeholders are substituted from vars in script_run.",
         @"inputSchema": @{ @"type": @"object", @"properties": @{ @"name": @{@"type": @"string"}, @"steps": @{@"type": @"array"} }, @"required": @[@"name", @"steps"] } },
      @{ @"name": @"script_run",
         @"description": @"Replay a saved script by name. Optional vars dict substitutes {{var}} in text/url/command fields.",
         @"inputSchema": @{ @"type": @"object", @"properties": @{ @"name": @{@"type": @"string"}, @"vars": @{@"type": @"object"} }, @"required": @[@"name"] } },
      @{ @"name": @"screen_text",
         @"description": @"Return the current screen as text: the accessibility UI tree (AXRole / AXLabel / AXValue, indented).",
         @"inputSchema": @{ @"type": @"object", @"properties": @{} } },
      @{ @"name": @"respring",
         @"description": @"Respring SpringBoard (killall -9 SpringBoard).",
         @"inputSchema": @{ @"type": @"object", @"properties": @{} } },
      @{ @"name": @"device_info",
         @"description": @"Device info: model, iOS version, hostname, uptime, jailbreak prefix.",
         @"inputSchema": @{ @"type": @"object", @"properties": @{} } },
    ];
}

static NSString *mj_call_tool(NSString *name, NSDictionary *args) {
    if ([name isEqualToString:@"run_command"]) {
        NSString *cmd = args[@"command"];
        if (![cmd isKindOfClass:[NSString class]] || !cmd.length) return mj_text_result(@"missing command", YES);
        int timeout = [args[@"timeout"] intValue];
        int ec = -1;
        NSString *out = mj_run_shell(cmd, timeout, &ec);
        return mj_text_result([NSString stringWithFormat:@"%@\n[exit %d]", out, ec], NO);
    }
    if ([name isEqualToString:@"read_file"]) {
        NSString *path = args[@"path"];
        NSData *d = [NSData dataWithContentsOfFile:path];
        if (!d) return mj_text_result([NSString stringWithFormat:@"cannot read %@", path], YES);
        NSString *enc = args[@"encoding"];
        NSString *s = [enc isEqualToString:@"base64"] ? nil : [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
        if (s) return mj_text_result(s, NO);
        return mj_text_result([d base64EncodedStringWithOptions:0], NO);
    }
    if ([name isEqualToString:@"write_file"]) {
        NSString *path = args[@"path"]; NSString *content = args[@"content"];
        NSData *d = [[args[@"encoding"] description] isEqualToString:@"base64"]
            ? [[NSData alloc] initWithBase64EncodedString:content options:0]
            : [content dataUsingEncoding:NSUTF8StringEncoding];
        if (!d) return mj_text_result(@"bad content", YES);
        [[NSFileManager defaultManager] createDirectoryAtPath:[path stringByDeletingLastPathComponent]
                                  withIntermediateDirectories:YES attributes:nil error:nil];
        NSError *e = nil;
        if (![d writeToFile:path options:NSDataWritingAtomic error:&e])
            return mj_text_result([NSString stringWithFormat:@"write failed: %@", e], YES);
        return mj_text_result([NSString stringWithFormat:@"wrote %lu bytes to %@", (unsigned long)d.length, path], NO);
    }
    if ([name isEqualToString:@"list_dir"]) {
        NSError *e = nil;
        NSArray *items = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:(args[@"path"] ?: @"/") error:&e];
        if (!items) return mj_text_result([NSString stringWithFormat:@"%@", e], YES);
        return mj_text_result([[items componentsJoinedByString:@"\n"] stringByAppendingString:@"\n"], NO);
    }
    if ([name isEqualToString:@"install_deb"]) {
        NSString *path = args[@"path"];
        if (![path isKindOfClass:[NSString class]] || !path.length) return mj_text_result(@"missing path", YES);
        int ec = -1;
        NSString *out = mj_run_shell([NSString stringWithFormat:@"dpkg -i '%@'", mj_escape_sh(path)], 180, &ec);
        return mj_text_result([NSString stringWithFormat:@"%@\n[exit %d]", out, ec], ec != 0);
    }
    if ([name isEqualToString:@"remove_package"]) {
        NSString *pid_ = args[@"id"];
        if (![pid_ isKindOfClass:[NSString class]] || !pid_.length) return mj_text_result(@"missing id", YES);
        int ec = -1;
        NSString *out = mj_run_shell([NSString stringWithFormat:@"dpkg -r '%@'", mj_escape_sh(pid_)], 120, &ec);
        return mj_text_result([NSString stringWithFormat:@"%@\n[exit %d]", out, ec], ec != 0);
    }
    if ([name isEqualToString:@"launch_app"]) {
        NSString *target = args[@"bundle_id"];
        if (![target isKindOfClass:[NSString class]] || !target.length) return mj_text_result(@"missing bundle_id", YES);
        int ec = -1;
        NSString *out = mj_run_shell([NSString stringWithFormat:@"uiopen --bundleid '%@'", mj_escape_sh(target)], 15, &ec);
        mj_record_step(@{ @"type": @"launch", @"bundle_id": target });
        return mj_text_result([NSString stringWithFormat:@"%@\n[exit %d]", out, ec], ec != 0);
    }
    if ([name isEqualToString:@"open_url"]) {
        NSString *target = args[@"url"];
        if (![target isKindOfClass:[NSString class]] || !target.length) return mj_text_result(@"missing url", YES);
        int ec = -1;
        NSString *out = mj_run_shell([NSString stringWithFormat:@"uiopen --url '%@'", mj_escape_sh(target)], 15, &ec);
        mj_record_step(@{ @"type": @"open_url", @"url": target });
        return mj_text_result([NSString stringWithFormat:@"%@\n[exit %d]", out, ec], ec != 0);
    }
    if ([name isEqualToString:@"tap"]) {
        CGFloat x = [args[@"x"] doubleValue], y = [args[@"y"] doubleValue];
        mj_tap(x, y);
        mj_record_step(@{ @"type": @"tap", @"x": @(x), @"y": @(y) });
        return mj_text_result([NSString stringWithFormat:@"tapped %.0f,%.0f", x, y], NO);
    }
    if ([name isEqualToString:@"type_text"]) {
        NSString *txt = args[@"text"];
        if (![txt isKindOfClass:[NSString class]]) return mj_text_result(@"missing text", YES);
        int n = mj_type_text(txt);
        mj_record_step(@{ @"type": @"text", @"text": txt });
        return mj_text_result([NSString stringWithFormat:@"typed %d chars", n], NO);
    }
    if ([name isEqualToString:@"script_list"]) {
        NSError *e = nil;
        NSArray *files = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:mj_scripts_dir() error:&e];
        if (!files) return mj_text_result(@"[]", NO);
        NSMutableArray *names = [NSMutableArray array];
        for (NSString *f in files) if ([f hasSuffix:@".json"]) [names addObject:[f stringByDeletingPathExtension]];
        return mj_text_result([[NSString alloc] initWithData:[NSJSONSerialization dataWithJSONObject:names options:0 error:nil] encoding:NSUTF8StringEncoding], NO);
    }
    if ([name isEqualToString:@"script_get"]) {
        NSString *nm = args[@"name"];
        if (![nm isKindOfClass:[NSString class]]) return mj_text_result(@"missing name", YES);
        NSData *d = [NSData dataWithContentsOfFile:mj_script_path(nm) ?: @""];
        if (!d) return mj_text_result(@"not found", YES);
        return mj_text_result([[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] ?: @"", NO);
    }
    if ([name isEqualToString:@"script_delete"]) {
        NSString *nm = args[@"name"];
        if (![nm isKindOfClass:[NSString class]]) return mj_text_result(@"missing name", YES);
        NSError *e = nil;
        BOOL ok = [[NSFileManager defaultManager] removeItemAtPath:mj_script_path(nm) error:&e];
        return mj_text_result(ok ? @"deleted" : [e description], !ok);
    }
    if ([name isEqualToString:@"script_save"]) {
        NSString *nm = args[@"name"];
        id steps = args[@"steps"];
        if (![nm isKindOfClass:[NSString class]] || ![steps isKindOfClass:[NSArray class]])
            return mj_text_result(@"need name + steps array", YES);
        [[NSFileManager defaultManager] createDirectoryAtPath:mj_scripts_dir() withIntermediateDirectories:YES attributes:nil error:nil];
        NSData *d = [NSJSONSerialization dataWithJSONObject:steps options:0 error:nil];
        if (!d) return mj_text_result(@"bad steps", YES);
        BOOL ok = [d writeToFile:mj_script_path(nm) atomically:YES];
        return mj_text_result(ok ? [NSString stringWithFormat:@"saved %@", mj_script_path(nm)] : @"write failed", !ok);
    }
    if ([name isEqualToString:@"script_record_start"]) {
        NSString *nm = args[@"name"];
        if (![nm isKindOfClass:[NSString class]] || !nm.length) return mj_text_result(@"missing name", YES);
        [[NSFileManager defaultManager] createDirectoryAtPath:[mj_recording_path() stringByDeletingLastPathComponent] withIntermediateDirectories:YES attributes:nil error:nil];
        NSDictionary *r = @{ @"name": nm, @"started": @([[NSDate date] timeIntervalSince1970]), @"steps": @[] };
        NSData *d = [NSJSONSerialization dataWithJSONObject:r options:0 error:nil];
        [d writeToFile:mj_recording_path() atomically:YES];
        return mj_text_result([NSString stringWithFormat:@"recording %@ ...", nm], NO);
    }
    if ([name isEqualToString:@"script_record_stop"]) {
        NSData *d = [NSData dataWithContentsOfFile:mj_recording_path() ?: @""];
        if (!d) return mj_text_result(@"not recording", YES);
        NSDictionary *r = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
        NSString *nm = r[@"name"] ?: @"script";
        NSArray *steps = r[@"steps"] ?: @[];
        [[NSFileManager defaultManager] createDirectoryAtPath:mj_scripts_dir() withIntermediateDirectories:YES attributes:nil error:nil];
        NSData *out = [NSJSONSerialization dataWithJSONObject:steps options:0 error:nil];
        BOOL ok = [out writeToFile:mj_script_path(nm) atomically:YES];
        [[NSFileManager defaultManager] removeItemAtPath:mj_recording_path() error:nil];
        return mj_text_result(ok ? [NSString stringWithFormat:@"saved %@ (%lu steps)", mj_script_path(nm), (unsigned long)steps.count] : @"write failed", !ok);
    }
    if ([name isEqualToString:@"script_run"]) {
        NSString *nm = args[@"name"];
        NSDictionary *vars = [args[@"vars"] isKindOfClass:[NSDictionary class]] ? args[@"vars"] : @{};
        if (![nm isKindOfClass:[NSString class]]) return mj_text_result(@"missing name", YES);
        return mj_text_result(mj_script_run(nm, vars), NO);
    }
    if ([name isEqualToString:@"swipe"]) {
        CGFloat x1 = [args[@"x1"] doubleValue], y1 = [args[@"y1"] doubleValue];
        CGFloat x2 = [args[@"x2"] doubleValue], y2 = [args[@"y2"] doubleValue];
        int steps = args[@"steps"] ? [args[@"steps"] intValue] : 20;
        mj_swipe(x1, y1, x2, y2, steps);
        mj_record_step(@{ @"type": @"swipe", @"x1": @(x1), @"y1": @(y1), @"x2": @(x2), @"y2": @(y2), @"steps": @(steps) });
        return mj_text_result([NSString stringWithFormat:@"swiped %.0f,%.0f -> %.0f,%.0f", x1, y1, x2, y2], NO);
    }
    if ([name isEqualToString:@"screen_text"]) {
        return mj_text_result(mj_screen_text(), NO);
    }
    if ([name isEqualToString:@"respring"]) {
        int ec = -1;
        mj_run_shell(@"killall -9 SpringBoard", 5, &ec);
        return mj_text_result(@"respring sent", NO);
    }
    if ([name isEqualToString:@"device_info"]) {
        struct utsname u; uname(&u);
        NSString *jb = @"none";
        if ([[NSFileManager defaultManager] fileExistsAtPath:@"/var/jb/usr/bin/dpkg"]) jb = @"/var/jb";
        else if ([[NSFileManager defaultManager] fileExistsAtPath:@"/usr/bin/dpkg"]) jb = @"/";
        NSString *s = [NSString stringWithFormat:@"model: %s\nkernel: %s\nos: %@\nhostname: %@\nuptime: %.0fs\njb prefix: %@\n",
                       u.machine, u.release, [[NSProcessInfo processInfo] operatingSystemVersionString],
                       [[NSProcessInfo processInfo] hostName],
                       [[NSProcessInfo processInfo] systemUptime], jb];
        return mj_text_result(s, NO);
    }
    return mj_text_result([NSString stringWithFormat:@"unknown tool: %@", name], YES);
}

#pragma mark - JSON-RPC

static id mj_handle_rpc(NSDictionary *req) {
    id ident = req[@"id"];
    NSString *method = req[@"method"];
    NSDictionary *params = [req[@"params"] isKindOfClass:[NSDictionary class]] ? req[@"params"] : @{};

    if ([method isEqualToString:@"notifications/initialized"] ||
        [method isEqualToString:@"notifications/cancelled"]) {
        return nil;   // notification: no response body
    }

    if ([method isEqualToString:@"initialize"]) {
        NSString *pv = params[@"protocolVersion"] ?: @"2025-03-26";
        return @{ @"jsonrpc": @"2.0", @"id": ident ?: [NSNull null],
                  @"result": @{ @"protocolVersion": pv,
                                @"capabilities": @{ @"tools": @{} },
                                @"serverInfo": @{ @"name": @"mcp-jailbreak",
                                                  @"version": [NSString stringWithUTF8String:kMJVersion] } } };
    }
    if ([method isEqualToString:@"ping"]) {
        return @{ @"jsonrpc": @"2.0", @"id": ident ?: [NSNull null], @"result": @{} };
    }
    if ([method isEqualToString:@"tools/list"]) {
        return @{ @"jsonrpc": @"2.0", @"id": ident ?: [NSNull null], @"result": @{ @"tools": mj_tools() } };
    }
    if ([method isEqualToString:@"tools/call"]) {
        NSString *name = params[@"name"];
        NSDictionary *args = [params[@"arguments"] isKindOfClass:[NSDictionary class]] ? params[@"arguments"] : @{};
        NSString *jsonText = mj_call_tool(name, args);
        NSData *d = [jsonText dataUsingEncoding:NSUTF8StringEncoding];
        id result = mj_json(d) ?: @{ @"content": @[ @{ @"type": @"text", @"text": jsonText ?: @"" } ] };
        return @{ @"jsonrpc": @"2.0", @"id": ident ?: [NSNull null], @"result": result };
    }
    if (ident == nil) return nil;
    return @{ @"jsonrpc": @"2.0", @"id": ident,
              @"error": @{ @"code": @(-32601), @"message": [NSString stringWithFormat:@"Method not found: %@", method ?: @"?"] } };
}

#pragma mark - HTTP

static NSDictionary *mj_parse_headers(NSString *head) {
    NSMutableDictionary *h = [NSMutableDictionary dictionary];
    NSArray *lines = [head componentsSeparatedByString:@"\r\n"];
    for (NSUInteger i = 1; i < lines.count; i++) {
        NSString *l = lines[i];
        NSRange r = [l rangeOfString:@":"];
        if (r.location == NSNotFound) continue;
        NSString *k = [[l substringToIndex:r.location] lowercaseString];
        NSString *v = [[l substringFromIndex:r.location + 1] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        h[k] = v;
    }
    return h;
}

static void mj_handle_conn(int fd) {
    NSMutableData *buf = [NSMutableData data];
    char tmp[4096];
    NSData *sep = [@"\r\n\r\n" dataUsingEncoding:NSUTF8StringEncoding];
    NSRange hdr = NSMakeRange(NSNotFound, 0);
    time_t deadline = time(NULL) + 10;

    while (time(NULL) < deadline) {
        ssize_t n = read(fd, tmp, sizeof(tmp));
        if (n <= 0) break;
        [buf appendBytes:tmp length:(NSUInteger)n];
        hdr = [buf rangeOfData:sep options:0 range:NSMakeRange(0, buf.length)];
        if (hdr.location != NSNotFound) break;
        if (buf.length > 1024 * 1024) break;
    }
    if (hdr.location == NSNotFound) { close(fd); return; }

    NSString *head = [[NSString alloc] initWithData:[buf subdataWithRange:NSMakeRange(0, hdr.location)] encoding:NSUTF8StringEncoding];
    NSArray *hl = [head componentsSeparatedByString:@"\r\n"];
    NSArray *parts = [hl.firstObject componentsSeparatedByString:@" "];
    NSString *method = parts.count > 0 ? parts[0] : @"";
    NSString *path = parts.count > 1 ? parts[1] : @"/";
    NSDictionary *headers = mj_parse_headers(head);

    NSUInteger bodyStart = hdr.location + hdr.length;
    NSInteger contentLength = [headers[@"content-length"] integerValue];
    NSMutableData *body = [NSMutableData dataWithData:[buf subdataWithRange:NSMakeRange(bodyStart, buf.length - bodyStart)]];
    while ((NSInteger)body.length < contentLength) {
        ssize_t n = read(fd, tmp, sizeof(tmp));
        if (n <= 0) break;
        [body appendBytes:tmp length:(NSUInteger)n];
    }
    if (contentLength > 0 && (NSInteger)body.length > contentLength)
        body.length = (NSUInteger)contentLength;

    // optional auth
    if (gToken.length) {
        NSString *auth = headers[@"authorization"];
        if (![auth isEqualToString:[NSString stringWithFormat:@"Bearer %@", gToken]]) {
            mj_send_json(fd, 401, @{ @"error": @"unauthorized" });
            close(fd);
            return;
        }
    }

    if ([path isEqualToString:@"/health"] && [method isEqualToString:@"GET"]) {
        mj_send_json(fd, 200, @{ @"status": @"ok", @"server": @"mcp-jailbreak",
                                 @"version": [NSString stringWithUTF8String:kMJVersion],
                                 @"screen": [NSString stringWithFormat:@"%.0fx%.0f", g_scrW, g_scrH] });
    } else if ([path isEqualToString:@"/screenshot"] && [method isEqualToString:@"GET"]) {
        NSData *sbShot = mj_sb_shot();
        if (sbShot.length) { mj_send_http(fd, 200, "image/png", sbShot); }
        else {
        int w = 0, h = 0;
        NSData *png = mj_take_screenshot(&w, &h);
        if (png.length) mj_send_http(fd, 200, "image/png", png);
        else mj_send_json(fd, 500, @{ @"error": @"screenshot failed" });
        }
    } else if ([path isEqualToString:@"/mcp"] && [method isEqualToString:@"POST"]) {
        id reqObj = mj_json(body);
        if (!reqObj) { mj_send_json(fd, 400, @{ @"error": @"invalid json" }); close(fd); return; }

        if ([reqObj isKindOfClass:[NSArray class]]) {
            NSMutableArray *resp = [NSMutableArray array];
            for (id one in (NSArray *)reqObj) {
                if (![one isKindOfClass:[NSDictionary class]]) continue;
                id r = mj_handle_rpc(one);
                if (r) [resp addObject:r];
            }
            if (resp.count) mj_send_json(fd, 200, resp); else mj_send_http(fd, 202, "application/json", nil);
        } else {
            id r = mj_handle_rpc(reqObj);
            if (r) mj_send_json(fd, 200, r); else mj_send_http(fd, 202, "application/json", nil);
        }
    } else if ([path isEqualToString:@"/mcp"]) {
        mj_send_json(fd, 405, @{ @"error": @"use POST /mcp" });
    } else {
        mj_send_json(fd, 404, @{ @"error": @"not found" });
    }
    close(fd);
}

static void *mj_conn_thread(void *arg) {
    int fd = (int)(intptr_t)arg;
    @autoreleasepool { mj_handle_conn(fd); }
    return NULL;
}

static void mj_load_config(void) {
    NSDictionary *c = [NSDictionary dictionaryWithContentsOfFile:[NSString stringWithUTF8String:kMJPlist]];
    if (c[@"port"]) gPort = [c[@"port"] intValue];
    if ([c[@"bind"] isKindOfClass:[NSString class]] && [c[@"bind"] length]) gBind = c[@"bind"];
    if ([c[@"token"] isKindOfClass:[NSString class]] && [c[@"token"] length]) gToken = c[@"token"];
}

int main(int argc, char *argv[]) {
    @autoreleasepool {
        signal(SIGPIPE, SIG_IGN);
        mj_load_config();
        for (int i = 1; i + 1 < argc; i++) {
            if (strcmp(argv[i], "--port") == 0) gPort = atoi(argv[i + 1]);
        }

        int sfd = socket(AF_INET, SOCK_STREAM, 0);
        if (sfd < 0) { fprintf(stderr, "socket failed\n"); return 1; }
        int one = 1;
        setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

        for (int i = 1; i + 1 < argc; i++) {
            if (strcmp(argv[i], "--bind") == 0) gBind = [NSString stringWithUTF8String:argv[i + 1]];
        }
        struct sockaddr_in a; memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_port = htons((uint16_t)gPort);
        a.sin_addr.s_addr = inet_addr(gBind.UTF8String);
        if (a.sin_addr.s_addr == INADDR_NONE) a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(sfd, (struct sockaddr *)&a, sizeof(a)) != 0) {
            fprintf(stderr, "bind(%d) failed: %s\n", gPort, strerror(errno));
            return 1;
        }
        listen(sfd, 16);
        fprintf(stdout, "mcp-jailbreak %s listening on %s:%d (token %s)\n",
                kMJVersion, gBind.UTF8String, gPort, gToken.length ? "on" : "off");
        fflush(stdout);

        for (;;) {
            struct sockaddr_in cl; socklen_t cll = sizeof(cl);
            int cfd = accept(sfd, (struct sockaddr *)&cl, &cll);
            if (cfd < 0) { if (errno == EINTR) continue; usleep(10000); continue; }
            pthread_t t;
            pthread_attr_t at; pthread_attr_init(&at);
            pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
            if (pthread_create(&t, &at, mj_conn_thread, (void *)(intptr_t)cfd) != 0) close(cfd);
            pthread_attr_destroy(&at);
        }
    }
    return 0;
}
