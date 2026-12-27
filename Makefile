export TARGET       = iphone:clang:latest:14.0
export ARCHS        = arm64 arm64e
export PACKAGE_BUILDNAME = MCPJailbreak

THEOS_PACKAGE_SCHEME ?= rootless
export THEOS_PACKAGE_SCHEME
ifeq ($(THEOS_PACKAGE_SCHEME),roothide)
export THEOS_PACKAGE_INSTALL_PREFIX =
else
export THEOS_PACKAGE_INSTALL_PREFIX = /var/jb
endif

export DEBUG        = 0
export FINALPACKAGE = 1

include $(THEOS)/makefiles/common.mk

TOOL_NAME = mcpjailbreakd
mcpjailbreakd_FILES = main.m
mcpjailbreakd_FRAMEWORKS = Foundation UIKit CoreGraphics IOKit
mcpjailbreakd_CFLAGS = -fobjc-arc -Wno-deprecated-declarations
ifdef MJ_LAN
mcpjailbreakd_CFLAGS += -DMJ_DEFAULT_BIND='"0.0.0.0"'
export PACKAGE_BUILDNAME = MCPJailbreakLAN
endif
mcpjailbreakd_LDFLAGS = -Wl,-no_dead_strip_inits_and_terms
mcpjailbreakd_CODESIGN_FLAGS = -Sentitlements.plist

include $(THEOS_MAKE_PATH)/tool.mk
