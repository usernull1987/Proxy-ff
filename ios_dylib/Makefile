SDK := $(shell xcrun --sdk iphoneos --show-sdk-path)
CC  := xcrun --sdk iphoneos clang++
ARCH := -arch arm64
FLAGS := -std=c++17 -ObjC++ -fobjc-arc -O2 -Wall -dynamiclib -isysroot $(SDK) $(ARCH) -miphoneos-version-min=13.0
LIBS := -framework Foundation

TARGET := libProxyFF.dylib

all: $(TARGET)

$(TARGET): HookCore.mm HookCore.hpp
	$(CC) $(FLAGS) HookCore.mm -o $(TARGET) $(LIBS)

clean:
	rm -f $(TARGET)

# Non-jailbroken IPA injection reference (run on macOS):
# 1. Unzip Target.ipa -> Payload/Target.app
# 2. cp libProxyFF.dylib Payload/Target.app/Frameworks/
# 3. insert_dylib --strip-codesig --inplace @executable_path/Frameworks/libProxyFF.dylib Payload/Target.app/Target
# 4. codesign -f -s "<Your Cert>" --entitlements entitlements.plist Payload/Target.app/Frameworks/libProxyFF.dylib
# 5. codesign -f -s "<Your Cert>" --entitlements entitlements.plist Payload/Target.app
# 6. Zip Payload -> Patched.ipa and sideload via Sideloadly / ESign / AltStore / TrollStore
