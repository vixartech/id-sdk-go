PLATFORM_DIR := $(CURDIR)/.platform
GOFMT_PATHS := $(wildcard *.go)
GO_MODULES_DOWNLOAD_MODE := readonly

go/lint go/vuln: export GOTOOLCHAIN ?= go1.26.11

include $(PLATFORM_DIR)/platform.mk
