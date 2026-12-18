#import <Foundation/Foundation.h>
#include <thread>
#include <chrono>
#include "HookCore.hpp"

// Configure your Control API URL (can be PC LAN IP for testing or VPS domain/IP in production)
static NSString* const kConfigEndpoint = @"http://192.168.1.5:8080/api/config";
static NSString* const kReportEndpoint = @"http://192.168.1.5:8080/api/il2cpp-report";
static NSString* const kApiToken = @""; // Optional Bearer token matching API_TOKEN env on server

namespace {

using namespace proxyff;

// Example original function pointer for a target aim/update method from dump.cs
using fn_AimHook = Vector3 (*)(void* self, Vector3 cam_pos, Vector3 cur_forward, void* method_info);
static fn_AimHook orig_AimHook = nullptr;

// Replacement function living inside our signed .dylib __TEXT segment (no W^X violation on jailed iOS)
Vector3 hook_AimHook(void* self, Vector3 cam_pos, Vector3 cur_forward, void* method_info) {
    Vector3 original_dir = orig_AimHook ? orig_AimHook(self, cam_pos, cur_forward, method_info) : cur_forward;

    if (!g_state.enabled.load() || !g_state.neck_lock.load()) {
        return original_dir;
    }

    // NOTE: Resolve actual enemy bone/position from your OB build's Il2CppDumper dump.cs
    // (player list + bone transform reader). When a valid target is inside g_state.fov:
    //   Vector3 desired = ComputeAimDirection(cam_pos, enemy_base_pos);
    //   if (AngleDegreesBetween(cur_forward, desired) <= g_state.fov.load()) return desired;
    return original_dir;
}

void ApplyConfigFromJSON(NSDictionary* cfg) {
    if (![cfg isKindOfClass:[NSDictionary class]]) return;

    if (cfg[@"enabled"]) g_state.enabled.store([cfg[@"enabled"] boolValue]);
    if (cfg[@"neck_lock"]) g_state.neck_lock.store([cfg[@"neck_lock"] boolValue]);
    if (cfg[@"lock_offset_y"]) g_state.lock_offset_y.store([cfg[@"lock_offset_y"] floatValue]);
    if (cfg[@"fov"]) g_state.fov.store([cfg[@"fov"] floatValue]);

    NSString* bone = cfg[@"lock_bone"];
    if ([bone isKindOfClass:[NSString class]]) {
        if ([bone isEqualToString:@"head"]) g_state.lock_bone.store(static_cast<int>(LockBone::Head));
        else if ([bone isEqualToString:@"neck"]) g_state.lock_bone.store(static_cast<int>(LockBone::Neck));
        else if ([bone isEqualToString:@"chest"]) g_state.lock_bone.store(static_cast<int>(LockBone::Chest));
        else g_state.lock_bone.store(static_cast<int>(LockBone::Custom));
    }
}

void StartConfigPollingLoop() {
    NSURL* url = [NSURL URLWithString:kConfigEndpoint];
    NSURLSessionConfiguration* sc = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    sc.timeoutIntervalForRequest = 3.0;
    NSURLSession* session = [NSURLSession sessionWithConfiguration:sc];

    while (true) {
        @autoreleasepool {
            NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:url];
            if (kApiToken.length > 0) {
                [req setValue:[NSString stringWithFormat:@"Bearer %@", kApiToken] forHTTPHeaderField:@"Authorization"];
            }
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            [[session dataTaskWithRequest:req completionHandler:^(NSData* data, NSURLResponse* resp, NSError* err) {
                if (!err && data) {
                    NSDictionary* root = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
                    if ([root isKindOfClass:[NSDictionary class]] && [root[@"config"] isKindOfClass:[NSDictionary class]]) {
                        ApplyConfigFromJSON(root[@"config"]);
                    }
                }
                dispatch_semaphore_signal(sem);
            }] resume];
            dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 4 * NSEC_PER_SEC));
        }
        std::this_thread::sleep_for(std::chrono::seconds(2));
    }
}

void ScanAndReportIl2Cpp(Il2CppApi& api) {
    if (!api.image_get_class_count || !api.image_get_class || !api.class_get_name) return;
    Il2CppDomain* domain = api.domain_get();
    if (!domain) return;

    NSMutableArray* matched = [NSMutableArray array];
    size_t asm_count = 0;
    const Il2CppAssembly** assemblies = api.domain_get_assemblies(domain, &asm_count);

    for (size_t i = 0; i < asm_count; ++i) {
        const Il2CppImage* img = api.assembly_get_image(assemblies[i]);
        if (!img) continue;
        size_t cls_count = api.image_get_class_count(img);
        for (size_t c = 0; c < cls_count; ++c) {
            Il2CppClass* klass = api.image_get_class(img, c);
            if (!klass) continue;
            const char* cname = api.class_get_name(klass);
            if (!cname) continue;
            if (!strstr(cname, "Player") && !strstr(cname, "Aim") && !strstr(cname, "Head") && !strstr(cname, "Neck")) {
                continue;
            }
            const char* ns = api.class_get_namespace ? api.class_get_namespace(klass) : "";
            NSMutableArray* fields_arr = [NSMutableArray array];
            if (api.class_get_fields && api.field_get_name && api.field_get_offset) {
                void* iter = nullptr;
                while (FieldInfo* f = api.class_get_fields(klass, &iter)) {
                    const char* fname = api.field_get_name(f);
                    size_t off = api.field_get_offset(f);
                    if (fname) {
                        [fields_arr addObject:@{@"name": @(fname), @"offset": [NSString stringWithFormat:@"0x%zx", off]}];
                    }
                }
            }
            NSMutableArray* methods_arr = [NSMutableArray array];
            if (api.class_get_methods) {
                void* miter = nullptr;
                while (const MethodInfo* m = api.class_get_methods(klass, &miter)) {
                    if (m->name) {
                        [methods_arr addObject:@{@"name": @(m->name), @"ptr": [NSString stringWithFormat:@"%p", m->methodPointer]}];
                    }
                }
            }
            [matched addObject:@{
                @"namespace": @(ns ? ns : ""),
                @"class": @(cname),
                @"fields": fields_arr,
                @"methods": methods_arr
            }];
            if (matched.count >= 60) break;
        }
        if (matched.count >= 60) break;
    }

    NSData* jsonBody = [NSJSONSerialization dataWithJSONObject:@{@"classes": matched} options:0 error:nil];
    if (!jsonBody) return;
    NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:kReportEndpoint]];
    req.HTTPMethod = @"POST";
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    if (kApiToken.length > 0) {
        [req setValue:[NSString stringWithFormat:@"Bearer %@", kApiToken] forHTTPHeaderField:@"Authorization"];
    }
    req.HTTPBody = jsonBody;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req] resume];
}

void InitUnityHooks() {
    // Wait for UnityFramework & IL2CPP metadata initialization before resolving classes
    void* unity_handle = nullptr;
    for (int attempt = 0; attempt < 30; ++attempt) {
        unity_handle = dlopen("UnityFramework.framework/UnityFramework", RTLD_LAZY | RTLD_NOLOAD);
        if (unity_handle) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    if (!unity_handle) return;

    Il2CppApi api;
    if (!api.init(unity_handle)) return;

    // Wait briefly for il2cpp_domain_get() to be ready
    for (int i = 0; i < 20 && !api.domain_get(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
    }

    ScanAndReportIl2Cpp(api);

    // TODO: Replace Namespace, ClassName, MethodName, param_count with exact values reported to /api/il2cpp-report
    // Example:
    // SwapMethodPointer(api, "COW.GamePlay", "<AimClass>", "<AimMethod>", 2, hook_AimHook, &orig_AimHook);
    (void)hook_AimHook;
}

} // namespace

__attribute__((constructor))
static void ProxyFFDylibEntry() {
    std::thread([]() {
        InitUnityHooks();
    }).detach();

    std::thread([]() {
        StartConfigPollingLoop();
    }).detach();
}
