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

MODULES = upload playback discovery endpoint link_search mdns_input snapshot negotiation \
	transfer photo_transfer ble_wake $(basename $(wildcard upload_http.c upload_reply.c))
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

# Opt-in: the TLS and socket modules plus the modules above, for a real glibc
# AArch64 target. Never part of `make`. See BUILD.md.
#
#   make tls-aarch64 TLS_SYSROOT=dir TLS_OPENSSL_INCLUDE=dir TLS_OPENSSL_LIB=dir
#
# Only headers from those directories and the compiler itself are accepted. The
# result is still a static library: nothing is linked or run.

TLS_MODULES = tls_session tls_writer tls_photo tls_reply tls_offer tls_discover tls_client \
	send_photo verified_source endpoint_connect endpoint_tls endpoint_send photo_file \
	send_wait mdns_rx
TLS_BUILD = $(BUILD)/tls-aarch64
TLS_OBJECTS = $(TLS_MODULES:%=$(TLS_BUILD)/%.o) $(MODULES:%=$(TLS_BUILD)/%.o)
TLS_LIBRARY = $(TLS_BUILD)/libairalpha-tls.a
# Replaces members in place instead of appending to an existing archive.
TLS_ARFLAGS = $(subst q,r,$(ARFLAGS))

override TLS_SYSROOT := $(patsubst %/,%,$(TLS_SYSROOT))
override TLS_OPENSSL_INCLUDE := $(patsubst %/,%,$(TLS_OPENSSL_INCLUDE))
override TLS_OPENSSL_LIB := $(patsubst %/,%,$(TLS_OPENSSL_LIB))
export TLS_SYSROOT TLS_OPENSSL_INCLUDE TLS_OPENSSL_LIB

# Shared OpenSSL libraries are preferred. Both must be of the same kind.
TLS_KIND = $(firstword $(foreach k,so.3 a,$(if $(wildcard \
	$(TLS_OPENSSL_LIB)/libssl.$(k)),$(if $(wildcard $(TLS_OPENSSL_LIB)/libcrypto.$(k)),$(k)))))
TLS_SSL = $(TLS_OPENSSL_LIB)/libssl.$(TLS_KIND)
TLS_CRYPTO = $(TLS_OPENSSL_LIB)/libcrypto.$(TLS_KIND)
TLS_LIBC = $(firstword $(wildcard $(foreach d,lib/aarch64-linux-gnu usr/lib/aarch64-linux-gnu \
	lib64 usr/lib64 lib usr/lib,$(TLS_SYSROOT)/$(d)/libc.so.6)))
# Older glibc releases keep threads and dlopen outside libc.so.6.
TLS_RUNTIME = $(TLS_LIBC) $(sort $(wildcard $(addprefix $(dir $(TLS_LIBC)),libpthread.so.0 \
	libdl.so.2 libm.so.6 ld-linux-aarch64.so.1) $(TLS_SYSROOT)/lib/ld-linux-aarch64.so.1))

TLS_CFLAGS = $(filter-out -ffreestanding -nostdlibinc,$(CFLAGS)) --sysroot=$(TLS_SYSROOT) \
	-isystem $(TLS_OPENSSL_INCLUDE) -isystem $(TLS_OPENSSL_INCLUDE)/aarch64-linux-gnu

.PHONY: tls-aarch64 tls-paths tls-inputs

tls-aarch64: $(TLS_LIBRARY)
	@echo 'Built $(TLS_LIBRARY) (static library, not linked or run)'

# Reports every bad path at once, before any path reaches a compiler. Takes the variable
# names, and d or f with the word for it.
define check-paths
	@bad=0; fail() { echo "error: $$*" >&2; bad=1; }; \
	for name in $(1); do \
	    eval "value=\$$$$name"; \
	    case "$$value" in \
	        '') fail "$$name is not set (absolute path required)";; \
	        *[!A-Za-z0-9_./+@=,-]*) fail "$$name contains unsupported characters";; \
	        /*) [ -$(2) "$$value" ] || fail "$$name is not a $(3): $$value";; \
	        *) fail "$$name must be an absolute path: $$value";; \
	    esac; \
	done; \
	[ $$bad = 0 ] || exit 1
endef

tls-paths:
	$(call check-paths,TLS_SYSROOT TLS_OPENSSL_INCLUDE TLS_OPENSSL_LIB,d,directory)

tls-inputs: tls-paths
	@bad=0; fail() { echo "error: $$*" >&2; bad=1; }; \
	mkdir -p $(TLS_BUILD) || exit 1; \
	for header in stdio.h string.h errno.h features.h; do \
	    [ -f $(TLS_SYSROOT)/usr/include/$$header ] || \
	        fail "no glibc header $(TLS_SYSROOT)/usr/include/$$header"; \
	done; \
	for header in ssl.h err.h evp.h x509.h x509v3.h opensslv.h; do \
	    [ -f $(TLS_OPENSSL_INCLUDE)/openssl/$$header ] || \
	        fail "no OpenSSL header $(TLS_OPENSSL_INCLUDE)/openssl/$$header"; \
	done; \
	[ -n '$(TLS_LIBC)' ] || fail 'no glibc libc.so.6 in TLS_SYSROOT'; \
	[ -n '$(TLS_KIND)' ] || \
	    fail 'TLS_OPENSSL_LIB needs libssl and libcrypto, both .so.3 or both .a'; \
	for lib in $(TLS_RUNTIME) $(if $(TLS_KIND),$(TLS_SSL) $(TLS_CRYPTO)); do \
	    { $(OBJDUMP) -f $$lib > $(TLS_BUILD)/format.txt && \
	      awk '/file format/ { n++; if ($$NF != "elf64-littleaarch64") bad = 1 } \
	          END { exit bad || !n }' $(TLS_BUILD)/format.txt; } || \
	        fail "not AArch64 little-endian ELF: $$lib"; \
	done; \
	if [ '$(TLS_KIND)' = so.3 ]; then \
	    $(OBJDUMP) -p $(TLS_SSL) | grep -q 'NEEDED.*libcrypto\.so\.3$$' || \
	        fail 'libssl.so.3 does not depend on libcrypto.so.3'; \
	fi; \
	[ $$bad = 0 ] || exit 1
	@printf '%s\n' '#include <features.h>' '#include <openssl/opensslv.h>' \
	    '#include <openssl/opensslconf.h>' \
	    '#if defined(__APPLE__) || !defined(__linux__) || !defined(__GLIBC__)' \
	    '#error TLS_SYSROOT does not hold Linux glibc headers' '#endif' \
	    '#if OPENSSL_VERSION_MAJOR != 3' \
	    '#error TLS_OPENSSL_INCLUDE does not hold OpenSSL 3 headers' '#endif' \
	    '#if defined(OPENSSL_SYS_MACOSX) || !defined(SIXTY_FOUR_BIT_LONG)' \
	    '#error OpenSSL headers were not configured for 64-bit Linux' '#endif' \
	    'AA_VERSION OPENSSL_VERSION_TEXT' > $(TLS_BUILD)/probe.c
	@$(CC) $(TLS_CFLAGS) -E -P $(TLS_BUILD)/probe.c -o $(TLS_BUILD)/probe.txt
	@version=$$(sed -n 's/^AA_VERSION "\(.*\)"$$/\1/p' $(TLS_BUILD)/probe.txt); \
	[ -n "$$version" ] && grep -aqF -e "$$version" $(TLS_CRYPTO) || { \
	    echo "error: headers are '$$version' but $(TLS_CRYPTO) is not" >&2; exit 1; }

# tls-inputs is phony, so objects from an earlier sysroot are never reused.
$(TLS_OBJECTS): $(TLS_BUILD)/%.o: %.c tls-inputs
	$(CC) $(TLS_CFLAGS) -MD -MF $(@:.o=.d) -c $< -o $@
	@tr -s ' \\' '\n\n' < $(@:.o=.d) | awk -v sys=$(TLS_SYSROOT)/ \
	    -v ssl=$(TLS_OPENSSL_INCLUDE)/ -v cc="$$($(CC) -print-resource-dir)/" ' \
	    !/^\// || /:$$/ || index($$0, ssl) == 1 || index($$0, cc) == 1 { next } \
	    index($$0, sys) == 1 && (!/\/openssl\// || index(ssl, sys) == 1) { next } \
	    { print "error: header from outside the target inputs: " $$0; bad = 1 } \
	    END { exit bad }' >&2

# Everything the modules need must be exported by the supplied libraries, and
# shared OpenSSL must not need a newer glibc than the sysroot has.
$(TLS_LIBRARY): $(TLS_OBJECTS) FORCE
	@$(OBJDUMP) -f $(TLS_OBJECTS) > $(TLS_BUILD)/formats.txt
	@awk '/file format/ { n++; if ($$NF != "elf64-littleaarch64") bad = 1 } \
	    END { if (bad || n != $(words $(TLS_OBJECTS))) { \
	        print "error: expected $(words $(TLS_OBJECTS)) AArch64 ELF objects"; exit 1 } }' \
	    $(TLS_BUILD)/formats.txt >&2
	@$(NM) -g $(TLS_OBJECTS) > $(TLS_BUILD)/modules.txt
	@$(NM) $(if $(filter a,$(TLS_KIND)),-g,-D) $(TLS_SSL) $(TLS_CRYPTO) > $(TLS_BUILD)/openssl.txt
	@$(NM) -D $(TLS_RUNTIME) > $(TLS_BUILD)/runtime.txt
	@awk -v shared=$(filter so.3,$(TLS_KIND)) ' \
	    FNR == 1 { file++ } { sub(/@@/, "@") } \
	    NF == 3 { have[$$3] = 1; sub(/@.*/, "", $$3); have[$$3] = 1 } \
	    NF == 2 && $$1 == "U" && file == 1 { need[$$2] = 1 } \
	    NF == 2 && $$1 == "U" && file == 2 && $$2 ~ /@GLIBC_/ { need[$$2] = 1; versions++ } \
	    END { for (s in need) if (!(s in have)) { \
	            print "error: not provided by the target libraries: " s; bad = 1 } \
	        if (shared != "" && !versions) { \
	            print "error: $(NM) reported no glibc versions for OpenSSL"; bad = 1 } \
	        exit bad }' $(TLS_BUILD)/modules.txt $(TLS_BUILD)/openssl.txt \
	    $(TLS_BUILD)/runtime.txt >&2
	$(AR) $(TLS_ARFLAGS) $@ $(TLS_OBJECTS)

# Opt-in: compiles the modules as tls-aarch64 does, then links those objects with static
# OpenSSL into one shared library. See BUILD.md. It is never run and has no entry point.
#
#   make shared-aarch64 BUILD=new-dir TLS_SYSROOT=dir TLS_OPENSSL_INCLUDE=dir \
#       TLS_OPENSSL_LIB=dir LINK_LLD=file LINK_GLIBC_RUNTIME=dir LINK_GLIBC_DEV=dir \
#       LINK_GCC_LIB=dir LINK_MAX_GLIBC=2.N [LINK_LWIP=dir LINK_AWDL=file]
#
# With LINK_LWIP, the pinned source of lwip_port/README.md, and LINK_AWDL, the library of
# awdl/README.md, the result also has lwIP, the AWDL node and the modules that use them.

PYTHON = python3
SHARED_BUILD = $(BUILD)/shared-aarch64
LWIP_BUILD = $(BUILD)/lwip-aarch64
LINK_DIRS = LINK_GLIBC_RUNTIME LINK_GLIBC_DEV LINK_GCC_LIB $(if $(LINK_LWIP),LINK_LWIP)
LINK_INPUTS = --lld $(LINK_LLD) --openssl-lib $(TLS_OPENSSL_LIB) \
	--glibc-runtime $(LINK_GLIBC_RUNTIME) --glibc-dev $(LINK_GLIBC_DEV) \
	--gcc-lib $(LINK_GCC_LIB) --max-glibc $(LINK_MAX_GLIBC)
export LINK_LLD LINK_GLIBC_RUNTIME LINK_GLIBC_DEV LINK_GCC_LIB LINK_MAX_GLIBC LINK_LWIP LINK_AWDL

.PHONY: shared-aarch64 link-inputs

link-inputs: tls-paths
	$(call check-paths,$(LINK_DIRS),d,directory)
	$(call check-paths,LINK_LLD $(if $(LINK_LWIP)$(LINK_AWDL),LINK_AWDL),f,file)
	@case "$$LINK_MAX_GLIBC" in 2.|2.*[!0-9]*|[!2]*|2|2[!.]*|'') \
	    echo 'error: LINK_MAX_GLIBC must be 2.N' >&2; exit 1;; esac
	@[ '$(TLS_KIND)' = a ] || { \
	    echo 'error: TLS_OPENSSL_LIB must hold only static libssl.a and libcrypto.a' >&2; exit 1; }
	@for dir in '$(SHARED_BUILD)' $(if $(LINK_LWIP),'$(LWIP_BUILD)'); do [ ! -e "$$dir" ] || { \
	    echo "error: $$dir exists, use a new BUILD directory" >&2; exit 1; }; done

# The objects wait for link-inputs only here, so a bad link input stops before compiling.
ifneq ($(filter shared-aarch64,$(MAKECMDGOALS)),)
tls-inputs: link-inputs
endif

shared-aarch64: link-inputs $(TLS_LIBRARY)
	$(if $(LINK_LWIP),$(PYTHON) -I lwip_port/build.py $(LINK_INPUTS) --lwip $(LINK_LWIP) \
	    --sysroot $(TLS_SYSROOT) --openssl-include $(TLS_OPENSSL_INCLUDE) --cc $(CC) \
	    --modules --out $(LWIP_BUILD))
	$(PYTHON) -I link_reference.py $(LINK_INPUTS) --objects $(TLS_BUILD) \
	    $(if $(LINK_LWIP),--lwip-objects $(LWIP_BUILD) --awdl-lib $(LINK_AWDL)) --out $(SHARED_BUILD)
