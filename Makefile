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

SUBPROJECTS += daemon
SUBPROJECTS += sb
SUBPROJECTS += prefs

include $(THEOS_MAKE_PATH)/aggregate.mk
