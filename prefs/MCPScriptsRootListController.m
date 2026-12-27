//
//  MCPScriptsRootListController — Settings → MCP Scripts
//  Lists /var/mobile/Library/MCPJailbreak/scripts/*.json and runs them via the
//  local mcp-jailbreak daemon (POST http://127.0.0.1:8090/mcp, script_run).
//

#import <Preferences/PSListController.h>
#import <Preferences/PSSpecifier.h>
#import <Preferences/PSTableCell.h>
#import <UIKit/UIKit.h>

#define kMCPDir @"/var/mobile/Library/MCPJailbreak/scripts"

@interface MCPScriptsRootListController : PSListController
@end

@implementation MCPScriptsRootListController

- (NSArray *)specifiers {
    if (!_specifiers) {
        NSMutableArray *specs = [NSMutableArray array];
        NSArray *files = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:kMCPDir error:NULL] ?: @[];
        NSArray *sorted = [files sortedArrayUsingSelector:@selector(compare:)];
        for (NSString *f in sorted) {
            if (![f hasSuffix:@".json"]) continue;
            PSSpecifier *s = [PSSpecifier preferenceSpecifierNamed:[f stringByDeletingPathExtension]
                                                             target:self set:NULL get:NULL detail:Nil cell:PSButtonCell edit:Nil];
            [s setProperty:f forKey:@"scriptFile"];
            s->action = @selector(runScript:);
            [specs addObject:s];
        }
        if (specs.count == 0) {
            PSSpecifier *empty = [PSSpecifier preferenceSpecifierNamed:@"(no scripts yet)" target:nil set:NULL get:NULL detail:Nil cell:PSStaticTextCell edit:Nil];
            [specs addObject:empty];
        }
        PSSpecifier *reload = [PSSpecifier preferenceSpecifierNamed:@"Reload list" target:self set:NULL get:NULL detail:Nil cell:PSButtonCell edit:Nil];
        reload->action = @selector(reloadList:);
        [specs addObject:reload];
        _specifiers = specs;
    }
    return _specifiers;
}

- (void)reloadList:(id)sender {
    _specifiers = nil;
    [self reloadSpecifiers];
}

- (void)showResult:(NSString *)text {
    UIViewController *vc = self;
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"MCP script"
                                                              message:text
                                                       preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    dispatch_async(dispatch_get_main_queue(), ^{ [vc presentViewController:a animated:YES completion:nil]; });
}

- (void)runScript:(PSSpecifier *)spec {
    NSString *file = [spec propertyForKey:@"scriptFile"];
    NSString *name = [file stringByDeletingPathExtension];
    NSDictionary *rpc = @{ @"jsonrpc": @"2.0", @"id": @1, @"method": @"tools/call",
                           @"params": @{ @"name": @"script_run", @"arguments": @{ @"name": name } } };
    NSData *body = [NSJSONSerialization dataWithJSONObject:rpc options:0 error:nil];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"http://127.0.0.1:8090/mcp"]];
    req.HTTPMethod = @"POST";
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    req.HTTPBody = body;
    req.timeoutInterval = 60;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSString *out = err ? [err localizedDescription] : [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (out.length > 500) out = [out substringToIndex:500];
        [self showResult:out ?: @"(empty)"];
    }] resume];
}

@end
