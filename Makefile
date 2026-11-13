PLATFORM_DIR := $(CURDIR)/.platform
GOFMT_PATHS := $(wildcard *.go)
GO_MODULES_DOWNLOAD_MODE := readonly

include $(PLATFORM_DIR)/platform.mk
