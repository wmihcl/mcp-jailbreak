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
