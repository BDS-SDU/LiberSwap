CXX ?= g++

CXXFLAGS ?= -Iinclude -Wall -O2
LDFLAGS ?= -lgmp -lssl -lcrypto

ifeq ($(OS),Windows_NT)
LDFLAGS += -lws2_32
endif

SRC_DIR := src
BUILD_DIR := build
LIB_DIR := lib

SRCS := $(wildcard $(SRC_DIR)/*.cpp)
OBJS := $(patsubst $(SRC_DIR)/%.cpp,$(BUILD_DIR)/%.o,$(SRCS))
STATIC_LIB := $(LIB_DIR)/libvtd.a
TEST_BIN := $(BUILD_DIR)/vtd_test

all: $(STATIC_LIB)

$(STATIC_LIB): $(OBJS)
	@mkdir -p $(LIB_DIR)
	ar rcs $@ $^

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.cpp
	@mkdir -p $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

test: $(STATIC_LIB)
	@mkdir -p $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -o $(TEST_BIN) $(SRCS) test/main.cpp $(LDFLAGS)
	./$(TEST_BIN)

clean:
	rm -rf $(BUILD_DIR) $(LIB_DIR)

.PHONY: all clean test
