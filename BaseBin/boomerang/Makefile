TARGET = boomerang

CC = clang

COMMON_CFLAGS = -framework Foundation -framework CoreServices -framework Security -I../.include -I./src -isysroot $(shell xcrun --sdk iphoneos --show-sdk-path) -miphoneos-version-min=15.0 -fobjc-arc -Wno-nullability-completeness-on-arrays -D BUILD_STANDALONE=$(BUILD_STANDALONE) -O2
LDFLAGS = -L../.build -ljailbreak

SRCS = $(wildcard src/*.c)

sign: $(TARGET)
	@ldid -Cadhoc -Sentitlements.plist $<

# Build each arch separately to work around ld segfault in Xcode 26.6 fat linking
$(TARGET): $(SRCS)
	$(CC) $(COMMON_CFLAGS) -arch arm64 $(LDFLAGS) -o $@_arm64 $^
	$(CC) $(COMMON_CFLAGS) -arch arm64e $(LDFLAGS) -o $@_arm64e $^
	lipo -create $@_arm64 $@_arm64e -output $@
	@rm -f $@_arm64 $@_arm64e

clean:
	@rm -f $(TARGET)
