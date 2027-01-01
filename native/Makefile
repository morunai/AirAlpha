# Static library of the offline modules for freestanding Linux AArch64 (ELF).
# It is not a camera executable: nothing is linked and no runtime is supplied.
#
#   make            build $(BUILD)/libairalpha.a and check it
#   make BUILD=dir  use another output directory
#
# The defaults use only the macOS command line tools. Their ar cannot index ELF
# members, so run an ELF-aware ranlib on the archive before linking with a
# linker that needs an index, or use AR=llvm-ar ARFLAGS=rcsD.

TARGET = aarch64-unknown-linux-gnu
BUILD ?= $(or $(TMPDIR),/tmp)/airalpha-aarch64
CC = clang
AR = ar
ARFLAGS = -cqS
NM = nm
OBJDUMP = objdump

CFLAGS = --target=$(TARGET) -march=armv8-a -std=c11 -ffreestanding -nostdlibinc -fPIC -O2 \
	-Wall -Wextra -Werror

MODULES = upload playback discovery snapshot negotiation transfer photo_transfer \
	$(basename $(wildcard upload_http.c upload_reply.c))
OBJECTS = $(MODULES:%=$(BUILD)/%.o)
LIBRARY = $(BUILD)/libairalpha.a

# Host headers and timestamps must not reach the output.
unexport CPATH C_INCLUDE_PATH SDKROOT
export ZERO_AR_DATE = 1
export LC_ALL = C

.PHONY: all check FORCE
.DELETE_ON_ERROR:

all: check

# negotiation.c needs these two hosted headers and no Linux sysroot is assumed.
# Standard C prototypes only. The functions stay unresolved in the archive.
$(BUILD)/include/stdio.h: Makefile
	@mkdir -p $(@D)
	@printf '%s\n' '#include <stddef.h>' \
	    'int snprintf(char *restrict, size_t, const char *restrict, ...);' > $@

$(BUILD)/include/string.h: Makefile
	@mkdir -p $(@D)
	@printf '%s\n' '#include <stddef.h>' \
	    'void *memcpy(void *restrict, const void *restrict, size_t);' \
	    'void *memmove(void *, const void *, size_t);' \
	    'void *memset(void *, int, size_t);' \
	    'int memcmp(const void *, const void *, size_t);' \
	    'size_t strlen(const char *);' \
	    'char *strchr(const char *, int);' \
	    'char *strcpy(char *restrict, const char *restrict);' > $@

$(BUILD)/%.o: %.c $(wildcard *.h) Makefile $(BUILD)/include/stdio.h $(BUILD)/include/string.h
	$(CC) $(CFLAGS) -isystem $(BUILD)/include -c $< -o $@

# Always rebuilt, so that the archive never keeps a module that has gone.
$(LIBRARY): $(OBJECTS) FORCE
	@rm -f $@
	$(AR) $(ARFLAGS) $@ $(OBJECTS)

check: $(LIBRARY)
	@$(OBJDUMP) -f $(LIBRARY) > $(BUILD)/formats.txt
	@awk '/file format/ { print; n++; if ($$NF != "elf64-littleaarch64") bad = 1 } \
	    END { if (bad || n != $(words $(OBJECTS))) { \
	        print "error: expected $(words $(OBJECTS)) AArch64 ELF members"; exit 1 } }' \
	    $(BUILD)/formats.txt
	@$(NM) -g $(OBJECTS) > $(BUILD)/symbols.txt
	@echo 'Unresolved runtime symbols:'
	@awk 'NF == 2 && ($$1 == "U" || $$1 == "w") { need[$$2] = 1 } NF == 3 { have[$$3] = 1 } \
	    END { for (s in need) if (!(s in have)) print "  " s }' $(BUILD)/symbols.txt | sort
