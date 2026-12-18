#pragma once

#include <atomic>
#include <cmath>
#include <cstdint>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <cstring>

namespace proxyff {

struct Vector3 {
    float x, y, z;
};

enum class LockBone : int {
    Head = 0,
    Neck = 1,
    Chest = 2,
    Custom = 3
};

struct ModState {
    std::atomic<bool> enabled{true};
    std::atomic<bool> neck_lock{false};
    std::atomic<int> lock_bone{static_cast<int>(LockBone::Neck)};
    std::atomic<float> lock_offset_y{0.12f};
    std::atomic<float> fov{45.0f};
};

inline ModState g_state;

// Minimal IL2CPP ABI types (Unity 2020-2023+ compatible layout; verify MethodInfo->methodPointer offset against dump)
struct Il2CppDomain;
struct Il2CppAssembly;
struct Il2CppImage;
struct Il2CppClass;
struct FieldInfo;

struct MethodInfo {
    void* methodPointer;
    void* invoker_method;
    const char* name;
};

using fn_il2cpp_domain_get = Il2CppDomain* (*)();
using fn_il2cpp_domain_get_assemblies = const Il2CppAssembly** (*)(const Il2CppDomain*, size_t*);
using fn_il2cpp_assembly_get_image = const Il2CppImage* (*)(const Il2CppAssembly*);
using fn_il2cpp_class_from_name = Il2CppClass* (*)(const Il2CppImage*, const char*, const char*);
using fn_il2cpp_class_get_method_from_name = MethodInfo* (*)(Il2CppClass*, const char*, int);
using fn_il2cpp_image_get_class_count = size_t (*)(const Il2CppImage*);
using fn_il2cpp_image_get_class = Il2CppClass* (*)(const Il2CppImage*, size_t);
using fn_il2cpp_class_get_name = const char* (*)(Il2CppClass*);
using fn_il2cpp_class_get_namespace = const char* (*)(Il2CppClass*);
using fn_il2cpp_class_get_methods = const MethodInfo* (*)(Il2CppClass*, void**);
using fn_il2cpp_class_get_fields = FieldInfo* (*)(Il2CppClass*, void**);
using fn_il2cpp_field_get_name = const char* (*)(FieldInfo*);
using fn_il2cpp_field_get_offset = size_t (*)(FieldInfo*);

struct Il2CppApi {
    fn_il2cpp_domain_get domain_get = nullptr;
    fn_il2cpp_domain_get_assemblies domain_get_assemblies = nullptr;
    fn_il2cpp_assembly_get_image assembly_get_image = nullptr;
    fn_il2cpp_class_from_name class_from_name = nullptr;
    fn_il2cpp_class_get_method_from_name class_get_method_from_name = nullptr;
    fn_il2cpp_image_get_class_count image_get_class_count = nullptr;
    fn_il2cpp_image_get_class image_get_class = nullptr;
    fn_il2cpp_class_get_name class_get_name = nullptr;
    fn_il2cpp_class_get_namespace class_get_namespace = nullptr;
    fn_il2cpp_class_get_methods class_get_methods = nullptr;
    fn_il2cpp_class_get_fields class_get_fields = nullptr;
    fn_il2cpp_field_get_name field_get_name = nullptr;
    fn_il2cpp_field_get_offset field_get_offset = nullptr;

    bool init(void* unity_handle) {
        if (!unity_handle) return false;
        domain_get = reinterpret_cast<fn_il2cpp_domain_get>(dlsym(unity_handle, "il2cpp_domain_get"));
        domain_get_assemblies = reinterpret_cast<fn_il2cpp_domain_get_assemblies>(dlsym(unity_handle, "il2cpp_domain_get_assemblies"));
        assembly_get_image = reinterpret_cast<fn_il2cpp_assembly_get_image>(dlsym(unity_handle, "il2cpp_assembly_get_image"));
        class_from_name = reinterpret_cast<fn_il2cpp_class_from_name>(dlsym(unity_handle, "il2cpp_class_from_name"));
        class_get_method_from_name = reinterpret_cast<fn_il2cpp_class_get_method_from_name>(dlsym(unity_handle, "il2cpp_class_get_method_from_name"));
        image_get_class_count = reinterpret_cast<fn_il2cpp_image_get_class_count>(dlsym(unity_handle, "il2cpp_image_get_class_count"));
        image_get_class = reinterpret_cast<fn_il2cpp_image_get_class>(dlsym(unity_handle, "il2cpp_image_get_class"));
        class_get_name = reinterpret_cast<fn_il2cpp_class_get_name>(dlsym(unity_handle, "il2cpp_class_get_name"));
        class_get_namespace = reinterpret_cast<fn_il2cpp_class_get_namespace>(dlsym(unity_handle, "il2cpp_class_get_namespace"));
        class_get_methods = reinterpret_cast<fn_il2cpp_class_get_methods>(dlsym(unity_handle, "il2cpp_class_get_methods"));
        class_get_fields = reinterpret_cast<fn_il2cpp_class_get_fields>(dlsym(unity_handle, "il2cpp_class_get_fields"));
        field_get_name = reinterpret_cast<fn_il2cpp_field_get_name>(dlsym(unity_handle, "il2cpp_field_get_name"));
        field_get_offset = reinterpret_cast<fn_il2cpp_field_get_offset>(dlsym(unity_handle, "il2cpp_field_get_offset"));
        return domain_get && domain_get_assemblies && assembly_get_image && class_from_name && class_get_method_from_name;
    }
};

/**
 * Jailed-iOS safe hook: swaps MethodInfo->methodPointer in writable heap/data memory.
 * Does NOT patch __TEXT pages and does NOT require JIT or mprotect(RWX).
 * Note: Your dylib must be signed inside the .ipa so its own functions live in valid signed __TEXT.
 */
template <typename FnType>
bool SwapMethodPointer(Il2CppApi& api,
                       const char* ns,
                       const char* klass_name,
                       const char* method_name,
                       int param_count,
                       FnType hook_fn,
                       FnType* out_orig) {
    Il2CppDomain* domain = api.domain_get();
    if (!domain) return false;

    size_t count = 0;
    const Il2CppAssembly** assemblies = api.domain_get_assemblies(domain, &count);
    for (size_t i = 0; i < count; ++i) {
        const Il2CppImage* img = api.assembly_get_image(assemblies[i]);
        if (!img) continue;
        Il2CppClass* klass = api.class_from_name(img, ns, klass_name);
        if (!klass) continue;
        MethodInfo* mi = api.class_get_method_from_name(klass, method_name, param_count);
        if (!mi || !mi->methodPointer) continue;

        *out_orig = reinterpret_cast<FnType>(mi->methodPointer);
        mi->methodPointer = reinterpret_cast<void*>(hook_fn);
        return true;
    }
    return false;
}

inline float EffectiveBoneOffsetY() {
    LockBone bone = static_cast<LockBone>(g_state.lock_bone.load());
    switch (bone) {
        case LockBone::Head:  return 0.25f;
        case LockBone::Neck:  return 0.12f;
        case LockBone::Chest: return 0.00f;
        case LockBone::Custom:
        default:              return g_state.lock_offset_y.load();
    }
}

inline Vector3 ComputeAimDirection(Vector3 cam_pos, Vector3 target_base_pos) {
    target_base_pos.y += EffectiveBoneOffsetY();
    Vector3 d{target_base_pos.x - cam_pos.x, target_base_pos.y - cam_pos.y, target_base_pos.z - cam_pos.z};
    float len = std::sqrt(d.x * d.x + d.y * d.y + d.z * d.z);
    if (len < 1e-5f) return {0.f, 0.f, 1.f};
    return {d.x / len, d.y / len, d.z / len};
}

inline float AngleDegreesBetween(Vector3 a, Vector3 b) {
    float dot = a.x * b.x + a.y * b.y + a.z * b.z;
    if (dot > 1.f) dot = 1.f;
    if (dot < -1.f) dot = -1.f;
    return std::acos(dot) * (180.0f / 3.14159265f);
}

} // namespace proxyff
