/**
 * @file knightbus.hpp
 * @brief Optional C++17 runtime loader and owning client for the KnightBus C ABI.
 * JSON encoding and application authentication remain the caller's responsibility.
 * Copyright (c) 2026 KnightBus contributors. SPDX-License-Identifier: MIT
 */
#pragma once
#include "knightbus.h"
#include <filesystem>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace knightbus::sdk {
/** @brief Stable SDK error, carrying no device data or credentials. */
class error : public std::runtime_error {
public:
    /** @brief Construct from a C ABI return code. */
    explicit error(uint16_t value) : std::runtime_error("KnightBus error " + std::to_string(value)), code(value) {}
    uint16_t code; ///< Stable KnightBus error number.
};

/** @brief Own one serialized management connection; library stays resident for Rust TLS cleanup. */
class client {
public:
    /** @brief Construct without loading the SDK or contacting the service. */
    client() = default;
    client(const client&) = delete;
    client& operator=(const client&) = delete;
    /** @brief Close once; activity leases expire even when best-effort cleanup fails. */
    ~client() { close(); }

    /**
     * @brief Load an absolute SDK path, negotiate all used facades, and open a service.
     * @param path Absolute library path; no working-directory search is performed.
     * @param endpoint UTF-8 service endpoint.
     */
    void open(const std::filesystem::path& path, const std::string& endpoint) {
        close();
        load(path);
        if (endpoint.empty()) { throw error(KB_INVALID); }
        check(open_(KB_ABI_VERSION, bytes(endpoint), endpoint.size(), &handle_));
    }
    /**
     * @brief Load the SDK without opening a service, for public identity validation.
     * @param path Absolute library path.
     */
    void load(const std::filesystem::path& path) {
        if (!path.is_absolute()) { throw error(KB_INVALID); }
        if (path == path_ && ready_) { return; }
        if (handle_) { throw error(KB_STATE); }
        ready_ = false;
#ifdef _WIN32
        auto library = LoadLibraryExW(path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        auto symbol = [library](const char* name) { return library ? GetProcAddress(library, name) : nullptr; };
#else
        auto library = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
        auto symbol = [library](const char* name) { return library ? dlsym(library, name) : nullptr; };
#endif
        if (!library) { throw error(KB_UNAVAILABLE); }
        auto abi = reinterpret_cast<decltype(&kb_abi_version)>(symbol("kb_abi_version"));
        auto json = reinterpret_cast<decltype(&kb_json_version)>(symbol("kb_json_version"));
        auto activity = reinterpret_cast<decltype(&kb_activity_version)>(symbol("kb_activity_version"));
        open_ = reinterpret_cast<decltype(open_)>(symbol("kb_service_open"));
        call_ = reinterpret_cast<decltype(call_)>(symbol("kb_call_json"));
        activity_ = reinterpret_cast<decltype(activity_)>(symbol("kb_activity_json"));
        validate_ = reinterpret_cast<decltype(validate_)>(symbol("kb_identity_validate"));
        close_ = reinterpret_cast<decltype(close_)>(symbol("kb_close"));
        data_ = reinterpret_cast<decltype(data_)>(symbol("kb_buffer_data"));
        size_ = reinterpret_cast<decltype(size_)>(symbol("kb_buffer_len"));
        free_ = reinterpret_cast<decltype(free_)>(symbol("kb_buffer_free"));
        if (!abi || !json || !activity || !open_ || !call_ || !activity_ || !validate_ || !close_ || !data_ || !size_ || !free_
            || abi() != KB_ABI_VERSION || json() != KB_JSON_VERSION || activity() != KB_ACTIVITY_VERSION) {
            throw error(KB_VERSION);
        }
        path_ = path;
        ready_ = true;
    }
    /** @brief Close and consume the handle, including when cleanup reports an error. */
    uint16_t close() noexcept {
        auto handle = std::exchange(handle_, nullptr);
        return handle ? close_(handle) : 0;
    }
    /** @brief Validate a public identity with the loaded SDK without enrolling it. */
    bool valid_identity(const std::string& json) const {
        if (!ready_) { throw error(KB_UNAVAILABLE); }
        return validate_(bytes(json), json.size()) == 0;
    }
    /** @brief Execute one raw JSON request; timeout includes SDK request pacing. */
    std::string call(const std::string& json, uint64_t timeout_ms) {
        if (!handle_) { throw error(KB_UNAVAILABLE); }
        KbBuffer* buffer = nullptr;
        auto code = call_(handle_, KB_JSON_VERSION, bytes(json), json.size(), timeout_ms, &buffer);
        return response(code, buffer);
    }
    /**
     * @brief Execute an activity request with synchronous cancellation between operations.
     * @param json Activity request; contains no application authentication credentials.
     * @param timeout_ms Per-operation timeout, including pacing (1..3000 ms).
     * @param cancelled Optional cancellation predicate, never retained.
     * @return Owned UTF-8 JSON reply.
     */
    std::string activity(const std::string& json, uint64_t timeout_ms, const std::function<bool()>& cancelled = {}) {
        if (!handle_) { throw error(KB_UNAVAILABLE); }
        KbBuffer* buffer = nullptr;
        auto probe = [](void* context) noexcept -> uint8_t {
            try {
                const auto& callback = *static_cast<const std::function<bool()>*>(context);
                return callback && callback();
            } catch (...) { return 1; }
        };
        auto code = activity_(handle_, KB_ACTIVITY_VERSION, bytes(json), json.size(), timeout_ms,
            probe, const_cast<std::function<bool()>*>(&cancelled), &buffer);
        return response(code, buffer);
    }
private:
    /** @brief Expose a borrowed UTF-8 byte range for the duration of a C call. */
    static const uint8_t* bytes(const std::string& text) { return reinterpret_cast<const uint8_t*>(text.data()); }
    /** @brief Translate stable C errors to an owned C++ exception. */
    static void check(uint16_t code) { if (code) { throw error(code); } }
    /** @brief Consume and free a bounded response, including error paths. */
    std::string response(uint16_t code, KbBuffer* buffer) {
        std::unique_ptr<KbBuffer, decltype(free_)> guard(buffer, free_);
        check(code);
        if (!buffer || size_(buffer) > KB_MAX_JSON || !data_(buffer)) { throw error(KB_INVALID); }
        return std::string(reinterpret_cast<const char*>(data_(buffer)), size_(buffer));
    }
    std::filesystem::path path_; ///< Last successfully loaded SDK path.
    bool ready_ = false; ///< All required symbols and versions were checked.
    KbHandle* handle_ = nullptr; ///< Uniquely owned C handle.
    decltype(&kb_service_open) open_ = nullptr; ///< Service constructor.
    decltype(&kb_call_json) call_ = nullptr; ///< Raw JSON facade.
    decltype(&kb_activity_json) activity_ = nullptr; ///< Activity facade.
    decltype(&kb_identity_validate) validate_ = nullptr; ///< Shared identity validation.
    decltype(&kb_close) close_ = nullptr; ///< Consuming destructor.
    decltype(&kb_buffer_data) data_ = nullptr; ///< Borrowed response bytes.
    decltype(&kb_buffer_len) size_ = nullptr; ///< Response bound.
    decltype(&kb_buffer_free) free_ = nullptr; ///< Response destructor.
};
} // namespace knightbus::sdk
