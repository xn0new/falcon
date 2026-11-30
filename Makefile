# ============================================================
# Falcon Project Makefile
# ============================================================

# Host compiler
CC := gcc

# MinGW-w64 cross compilers
MINGW64_CC := x86_64-w64-mingw32-gcc
MINGW32_CC := i686-w64-mingw32-gcc

# Project directories
SRC_DIR  := src
INC_DIR  := include
TEST_DIR := test
STUB_DIR := $(SRC_DIR)/stub

BUILD_DIR   := build
DEBUG_DIR   := $(BUILD_DIR)/debug
RELEASE_DIR := $(BUILD_DIR)/release
TEST_BUILD  := $(BUILD_DIR)/test
STUB_BUILD  := $(BUILD_DIR)/stub

# Output names
TARGET      := falcon
TEST_TARGET := falcon_tests.exe
STUB_TARGET := falcon.exe

# ============================================================
# Host compiler flags
# ============================================================

COMMON_FLAGS := -m64 -std=c23 \
                -Wall -Wextra -Wpedantic \
                -Wshadow -Wformat=2 \
                -Wstrict-prototypes \
                -I$(INC_DIR) \
				-DHEADER_PATH='"$(shell pwd)/src/stub/enc_pe.h"' \
				-DCWD_PATH='"$(shell pwd)"' \
				-D_POSIX_C_SOURCE=200809L

DEBUG_FLAGS := -O0 -g3 \
               -DDEBUG \
               -fno-omit-frame-pointer \
               -fsanitize=address,undefined \
               -fno-optimize-sibling-calls

DEBUG_LDFLAGS := -fsanitize=address,undefined

RELEASE_FLAGS := -O3 \
                 -DNDEBUG \
                 -march=x86-64 \
                 -flto

RELEASE_LDFLAGS := -flto

# ============================================================
# Test compiler flags (MinGW-w64 x64)
# ============================================================

TEST_FLAGS := -m64 -std=c23 \
              -Wall -Wextra -Wpedantic \
              -O0 -g3 \
              -I$(INC_DIR)

# ============================================================
# Freestanding stub flags
# ============================================================

# No standard headers, CRT startup, stack protector, or compiler
# substitution with built-in library routines.
STUB_FLAGS := -std=c23 \
              -Wall -Wextra -Wpedantic \
              -O2 \
              -ffreestanding \
              -fno-builtin \
              -fno-stack-protector \
              -fno-asynchronous-unwind-tables \
              -fno-unwind-tables \
              -nostdinc \
              -I$(INC_DIR) \
              -I$(STUB_DIR)

STUB_LDFLAGS := -nostdlib

# ============================================================
# Source discovery
# ============================================================

# Do not compile freestanding stub sources into the native host app.
SRC_FILES := $(shell find $(SRC_DIR) -type f -name '*.c' ! -path '$(STUB_DIR)/*')
TEST_FILES := $(shell find $(TEST_DIR) -type f -name '*.c')
STUB_FILES := $(shell find $(STUB_DIR) -type f -name '*.c')

DEBUG_OBJS := $(patsubst $(SRC_DIR)/%.c,$(DEBUG_DIR)/%.o,$(SRC_FILES))
RELEASE_OBJS := $(patsubst $(SRC_DIR)/%.c,$(RELEASE_DIR)/%.o,$(SRC_FILES))
TEST_OBJS := $(patsubst $(TEST_DIR)/%.c,$(TEST_BUILD)/%.o,$(TEST_FILES))

STUB64_OBJS := $(patsubst $(STUB_DIR)/%.c,$(STUB_BUILD)/x64/%.o,$(STUB_FILES))
STUB32_OBJS := $(patsubst $(STUB_DIR)/%.c,$(STUB_BUILD)/x86/%.o,$(STUB_FILES))

DEBUG_DEPS   := $(DEBUG_OBJS:.o=.d)
RELEASE_DEPS := $(RELEASE_OBJS:.o=.d)
TEST_DEPS    := $(TEST_OBJS:.o=.d)
STUB64_DEPS  := $(STUB64_OBJS:.o=.d)
STUB32_DEPS  := $(STUB32_OBJS:.o=.d)

# ============================================================
# Targets
# ============================================================

.PHONY: all debug release test stub stub-x64 stub-x86 clean

all: debug

debug: $(DEBUG_DIR)/$(TARGET)

release: $(RELEASE_DIR)/$(TARGET)

test: $(TEST_BUILD)/$(TEST_TARGET)

# Build both freestanding Windows stub executables.
stub: stub-x64 stub-x86

stub-x64: $(STUB_BUILD)/x64/$(STUB_TARGET)

stub-x86: $(STUB_BUILD)/x86/$(STUB_TARGET)

# ============================================================
# Native debug build
# ============================================================

$(DEBUG_DIR)/$(TARGET): $(DEBUG_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(COMMON_FLAGS) $(DEBUG_FLAGS) \
		$(DEBUG_OBJS) $(DEBUG_LDFLAGS) -o $@

$(DEBUG_DIR)/%.o: $(SRC_DIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(COMMON_FLAGS) $(DEBUG_FLAGS) \
		-MMD -MP -c $< -o $@

# ============================================================
# Native release build
# ============================================================

$(RELEASE_DIR)/$(TARGET): $(RELEASE_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(COMMON_FLAGS) $(RELEASE_FLAGS) \
		$(RELEASE_OBJS) $(RELEASE_LDFLAGS) -o $@

$(RELEASE_DIR)/%.o: $(SRC_DIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(COMMON_FLAGS) $(RELEASE_FLAGS) \
		-MMD -MP -c $< -o $@

# ============================================================
# Test build (MinGW-w64 x64)
# ============================================================

$(TEST_BUILD)/$(TEST_TARGET): $(TEST_OBJS)
	@mkdir -p $(dir $@)
	$(MINGW64_CC) $(TEST_OBJS) -o $@

$(TEST_BUILD)/%.o: $(TEST_DIR)/%.c
	@mkdir -p $(dir $@)
	$(MINGW64_CC) $(TEST_FLAGS) \
		-MMD -MP -c $< -o $@

# ============================================================
# Freestanding Windows stub: x86_64
# ============================================================

$(STUB_BUILD)/x64/$(STUB_TARGET): $(STUB64_OBJS)
	@mkdir -p $(dir $@)
	$(MINGW64_CC) -m64 -O2 -ffunction-sections $(STUB_LDFLAGS) \
		-fdata-sections -fmerge-all-constants -Wl,--entry,FalconEntry \
		$(STUB64_OBJS) -lgcc -o $@

$(STUB_BUILD)/x64/%.o: $(STUB_DIR)/%.c
	@mkdir -p $(dir $@)
	$(MINGW64_CC) -m64 $(STUB_FLAGS) \
		-MMD -MP -c $< -o $@

# ============================================================
# Freestanding Windows stub: x86
# ============================================================

$(STUB_BUILD)/x86/$(STUB_TARGET): $(STUB32_OBJS)
	@mkdir -p $(dir $@)
	$(MINGW32_CC) -m32 -O2 -ffunction-sections $(STUB_LDFLAGS) \
		-fdata-sections -fmerge-all-constants -Wl,--entry,_FalconEntry \
		$(STUB32_OBJS) -lgcc -o $@

$(STUB_BUILD)/x86/%.o: $(STUB_DIR)/%.c
	@mkdir -p $(dir $@)
	$(MINGW32_CC) -m32 $(STUB_FLAGS) \
		-MMD -MP -c $< -o $@

# ============================================================
# Generated header dependencies
# ============================================================

-include $(DEBUG_DEPS)
-include $(RELEASE_DEPS)
-include $(TEST_DEPS)
-include $(STUB64_DEPS)
-include $(STUB32_DEPS)

# ============================================================
# Cleanup
# ============================================================

clean:
	rm -rf $(BUILD_DIR)

