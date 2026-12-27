include $(THEOS)/makefiles/common.mk

TWEAK_NAME = MCPSpringBoard
MCPSpringBoard_FILES = Tweak.x
MCPSpringBoard_FRAMEWORKS = Foundation UIKit CoreGraphics
MCPSpringBoard_CFLAGS = -fobjc-arc -Wno-deprecated-declarations
MCPSpringBoard_LDFLAGS = -Wl,-no_dead_strip_inits_and_terms -Wl,-U,_mcpsb_keep
include $(THEOS_MAKE_PATH)/tweak.mk
