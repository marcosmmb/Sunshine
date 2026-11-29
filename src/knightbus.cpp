/**
 * @file src/knightbus.cpp
 * @brief Stream lifecycle adapter for the KnightBus management SDK.
 */
// standard includes
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <map>
#include <mutex>
#include <stdexcept>
#include <thread>

// lib includes
#include <boost/asio/ip/address.hpp>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

// local includes
#include "config.h"
#include "knightbus.h"
#include "logging.h"
#include "network.h"
#include "platform/common.h"

#ifdef _WIN32
  // lib includes
  #include <windows.h>
#else
  // standard includes
  #include <dlfcn.h>
#endif

namespace knightbus {
  namespace {
    constexpr uint64_t timeout_ms = 2000;  ///< SDK operation deadline.
    constexpr auto request_spacing = std::chrono::milliseconds(40);  ///< Below the IPC limit of 32 requests/second.
    constexpr auto renewal_interval = std::chrono::seconds(3);  ///< Leaves room for bounded SDK calls before expiry.
    constexpr std::size_t setup_fields = 5;  ///< Version, nonce, exporter and two transport ports.
    constexpr uint64_t lease_ms = 15000;  ///< Crash cleanup deadline.
    constexpr auto poll_interval = std::chrono::seconds(2);  ///< Below the SDK rate limit.
    constexpr std::size_t max_devices = 8;  ///< Native importer capacity.
    constexpr std::size_t fingerprint_bytes = 32;  ///< SHA-256 width.
    constexpr std::size_t max_certificate_bytes = 16 * 1024;  ///< SDK certificate bound.

    /**
     * @brief Build a shared SDK command.
     * @param args Command and arguments.
     * @return SDK request.
     */
    json command(std::initializer_list<std::string> args) {
      return {{"kind", "control"}, {"value", args}};
    }

    /**
     * @brief Build a shared host administration request.
     * @param value Host request.
     * @return SDK request.
     */
    json host(json value) {
      return {{"kind", "host"}, {"value", std::move(value)}};
    }

    /**
     * @brief Decode canonical lowercase hexadecimal.
     * @param value Encoded bytes.
     * @return Decoded bytes.
     */
    std::string unhex(const std::string &value) {
      constexpr std::string_view digits = "0123456789abcdef";
      if (value.empty() || value.size() % 2) {
        throw std::invalid_argument("Invalid USB identity");
      }
      std::string out;
      for (std::size_t i = 0; i < value.size(); i += 2) {
        auto high = digits.find(value[i]);
        auto low = digits.find(value[i + 1]);
        if (high == digits.npos || low == digits.npos) {
          throw std::invalid_argument("Invalid USB identity");
        }
        out.push_back(static_cast<char>((high << 4) | low));
      }
      return out;
    }

    /**
     * @brief Check a public DER certificate against its SHA-256 identity.
     * @param identity Public certificate and fingerprint.
     * @return Whether the identity matches.
     */
    bool valid_identity(const json &identity) {
      const auto certificate = identity.at("certificate").get<std::string>();
      if (certificate.size() > max_certificate_bytes * 2) {
        return false;
      }
      const auto bytes = unhex(certificate);
      const auto fingerprint = unhex(identity.at("fingerprint").get<std::string>());
      unsigned char digest[SHA256_DIGEST_LENGTH];
      SHA256(reinterpret_cast<const unsigned char *>(bytes.data()), bytes.size(), digest);
      const auto *start = reinterpret_cast<const unsigned char *>(bytes.data());
      const auto *cursor = start;
      std::unique_ptr<X509, decltype(&X509_free)> cert(d2i_X509(nullptr, &cursor, bytes.size()), X509_free);
      return cert && cursor == start + bytes.size() && fingerprint.size() == sizeof(digest) &&
             CRYPTO_memcmp(digest, fingerprint.data(), sizeof(digest)) == 0;
    }

    /**
     * @brief A failed SDK operation, preserving the stable error code.
     */
    class sdk_error: public std::runtime_error {
    public:
      /**
       * @brief Stable SDK availability errors.
       */
      enum code_t : uint16_t {
        unavailable = 4,  ///< Service or exporter unavailable.
        denied = 5,  ///< Exporter has not granted access.
        not_found = 6,  ///< Device or exporter absent.
      };

      uint16_t code;  ///< KnightBus error number.

      /**
       * @brief Describe an SDK error without exposing credentials.
       * @param code SDK error number.
       */
      explicit sdk_error(uint16_t code):
          std::runtime_error("KnightBus error " + std::to_string(code)),
          code(code) {}
    };

    // SDK declarations adapted from KnightBus; see docs/legal.md for the MIT notice.
    struct KbHandle;  ///< Opaque SDK control handle.
    struct KbBuffer;  ///< Opaque SDK response buffer.
    constexpr uint32_t abi_version = 1;  ///< KnightBus C ABI version.
    constexpr uint32_t json_version = 1;  ///< KnightBus JSON facade version.
    constexpr std::size_t max_json_bytes = 256 * 1024;  ///< SDK JSON response limit.

    /**
     * @brief Load SDK symbols without searching the working directory.
     * @param path Absolute library path.
     * @return Symbol resolver; the library remains resident for Rust TLS destructors.
     */
    auto load_library(const std::filesystem::path &path) {
#ifdef _WIN32
      auto library = LoadLibraryExW(path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
      return [library](const char *name) {
        return library ? GetProcAddress(library, name) : nullptr;
      };
#else
      auto library = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
      return [library](const char *name) {
        return library ? dlsym(library, name) : nullptr;
      };
#endif
    }

    /**
     * @brief Lazily load the bundled SDK.
     */
    class sdk_t: public control_t {
      std::chrono::steady_clock::time_point next_call;  ///< Earliest next IPC request.
      KbHandle *handle = nullptr;  ///< Owned management handle.
      uint16_t (*call_json)(KbHandle *, uint32_t, const uint8_t *, std::size_t, uint64_t, KbBuffer **) = nullptr;  ///< JSON facade.
      uint16_t (*close)(KbHandle *) = nullptr;  ///< Handle destructor.
      const uint8_t *(*data)(const KbBuffer *) = nullptr;  ///< Borrowed response bytes.
      std::size_t (*size)(const KbBuffer *) = nullptr;  ///< Response length.
      void (*free)(KbBuffer *) = nullptr;  ///< Response destructor.

    public:
      /**
       * @brief Load and negotiate the SDK before connecting to the local service.
       */
      sdk_t() {
        const auto path = platf::appdata().parent_path() / "tools" / "knightbus" / "knightbus.dll";
        auto symbol = load_library(path);
        // Keep the library resident for Rust thread-local destructors.
        auto abi = reinterpret_cast<uint32_t (*)()>(symbol("kb_abi_version"));
        auto version = reinterpret_cast<uint32_t (*)()>(symbol("kb_json_version"));
        auto open = reinterpret_cast<uint16_t (*)(uint32_t, const uint8_t *, std::size_t, KbHandle **)>(symbol("kb_service_open"));
        call_json = reinterpret_cast<decltype(call_json)>(symbol("kb_call_json"));
        close = reinterpret_cast<decltype(close)>(symbol("kb_close"));
        data = reinterpret_cast<decltype(data)>(symbol("kb_buffer_data"));
        size = reinterpret_cast<decltype(size)>(symbol("kb_buffer_len"));
        free = reinterpret_cast<decltype(free)>(symbol("kb_buffer_free"));
        if (!abi || !version || !open || !call_json || !close || !data || !size || !free || abi() != abi_version || version() != json_version) {
          throw std::runtime_error("KnightBus SDK missing or incompatible");
        }
        constexpr std::string_view endpoint = R"(\\.\pipe\knightbus-sunshine)";
        if (auto error = open(abi_version, reinterpret_cast<const uint8_t *>(endpoint.data()), endpoint.size(), &handle)) {
          throw sdk_error(error);
        }
      }

      ~sdk_t() override {
        if (handle) {
          close(handle);
        }
      }

      /**
       * @brief Execute one bounded request on this worker's handle.
       * @param request Management request.
       * @return Decoded SDK reply.
       */
      json call(const json &request) override {
        std::this_thread::sleep_until(next_call);
        next_call = std::chrono::steady_clock::now() + request_spacing;
        const auto bytes = request.dump();
        KbBuffer *buffer = nullptr;
        if (auto error = call_json(handle, json_version, reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size(), timeout_ms, &buffer)) {
          throw sdk_error(error);
        }
        std::unique_ptr<KbBuffer, decltype(free)> guard(buffer, free);
        if (!buffer || size(buffer) > max_json_bytes || !data(buffer)) {
          throw std::runtime_error("Invalid KnightBus response");
        }
        return json::parse(data(buffer), data(buffer) + size(buffer));
      }
    };
  }  // namespace

  bool valid_request(const json &request) {
    try {
      return request.is_object() && request.size() == setup_fields && request.at("version") == protocol_version &&
             unhex(request.at("nonce").get<std::string>()).size() == fingerprint_bytes &&
             request.at("usb_port") == usb_port && request.at("control_port") == control_port &&
             valid_identity(request.at("exporter"));
    } catch (const std::exception &) {
      return false;
    }
  }

  json control_t::status() {
    return call(host({{"operation", "status"}})).at("host").at("value");
  }

  void control_t::pair(const json &identity) {
    call(host({{"operation", "pair"}, {"certificate", identity.at("certificate")}, {"fingerprint", identity.at("fingerprint")}}));
  }

  void control_t::lease(const json &identity, const std::string &address, const std::string &token) {
    const auto target = net::addr_to_url_escaped_string(boost::asio::ip::make_address(address)) + ":";
    call(host({{"operation", "lease_import"}, {"fingerprint", identity.at("fingerprint")}, {"usb", target + std::to_string(usb_port)}, {"control", target + std::to_string(control_port)}, {"token", token}, {"ttl_ms", lease_ms}}));
  }

  void control_t::renew(const std::string &token) {
    call(host({{"operation", "renew_import"}, {"token", token}, {"ttl_ms", lease_ms}}));
  }

  void control_t::release(const std::string &token) {
    call(host({{"operation", "release_import"}, {"token", token}}));
  }

  json control_t::devices() {
    return call(command({"list"})).at("devices");
  }

  json control_t::attach(const json &key) {
    return call(command({"attach", key.at("id"), key.at("generation")})).at("session");
  }

  json control_t::session(const json &id) {
    return call(command({"status", id.at("epoch"), id.at("serial")})).at("session");
  }

  importer_t::importer_t(control_t &control, std::string token, clock_t now):
      now(std::move(now)),
      control(control),
      token(std::move(token)) {}

  json importer_t::begin(const json &request, const std::string &address) {
    if (owned || !valid_request(request)) {
      throw std::invalid_argument("Invalid USB setup");
    }
    const auto ip = boost::asio::ip::make_address(address);
    if (ip.is_unspecified() || ip.is_multicast()) {
      throw std::invalid_argument("Invalid exporter address");
    }
    const auto status = control.status();
    if (!status.at("importer").get<bool>() || status.at("role") != "idle" || !valid_identity(status)) {
      throw std::runtime_error("KnightBus importer unavailable or already in use");
    }
    const auto &exporter = request.at("exporter");
    control.pair(exporter);
    owned = true;
    renewed = now();
    control.lease(exporter, address, token);
    return {{"version", protocol_version}, {"nonce", request.at("nonce")}, {"importer", {{"certificate", status.at("certificate")}, {"fingerprint", status.at("fingerprint")}}}};
  }

  void importer_t::renew() {
    const auto started = now();
    const auto elapsed = started - renewed;
    if (elapsed + std::chrono::milliseconds(timeout_ms) + request_spacing >= std::chrono::milliseconds(lease_ms)) {
      throw std::runtime_error("KnightBus importer lease expired");
    }
    if (elapsed >= renewal_interval) {
      control.renew(token);
      renewed = started;
    }
  }

  void importer_t::poll() {
    if (!owned) {
      return;
    }
    renew();
    for (auto &previous : sessions) {
      const auto &id = previous.at("id");
      renew();
      const auto session = control.session(id);
      if (session.at("state") != previous.at("state")) {
        BOOST_LOG(info) << "KnightBus USB state: " << session.at("state").get<std::string>();
        previous = session;
      }
      if (session.at("error") != nullptr || session.at("state") == "quarantined") {
        throw std::runtime_error("KnightBus USB attachment failed: " + session.at("state").get<std::string>());
      }
    }
    json inventory;
    renew();
    try {
      inventory = control.devices();
    } catch (const sdk_error &error) {
      // The client grants access after receiving our identity.
      if (!sessions.empty() || (error.code != sdk_error::unavailable && error.code != sdk_error::denied && error.code != sdk_error::not_found)) {
        throw;
      }
      BOOST_LOG(debug) << "KnightBus: waiting for exporter (" << error.code << ')';
      return;
    }
    for (const auto &device : inventory) {
      const auto &key = device.at("key");
      if (attempted.size() >= max_devices || device.at("busy").get<bool>() || std::any_of(attempted.begin(), attempted.end(), [&](const auto &previous) {
            return previous.at("id") == key.at("id");
          })) {
        continue;
      }
      attempted.push_back(key);
      renew();
      const auto session = control.attach(key);
      sessions.push_back(session);
      BOOST_LOG(info) << "KnightBus USB attachment requested";
    }
  }

  void importer_t::stop() {
    if (owned) {
      control.release(token);
      owned = false;
      BOOST_LOG(info) << "KnightBus USB release requested";
    }
  }

  namespace {
    /**
     * @brief A running stream and its cancellation signal.
     */
    struct stream_t {
      std::string certificate;  ///< Authenticated client certificate.
      std::string address;  ///< Actual stream peer address.
      std::atomic_bool alive = true;  ///< Cleared without waiting for SDK calls.
    };

    /**
     * @brief One bounded setup request.
     */
    struct request_t {
      std::shared_ptr<stream_t> stream;  ///< Exact stream incarnation.
      json request;  ///< Public identity exchange.
      std::function<void(int, json)> reply;  ///< HTTP completion.
    };

  }  // namespace

  /**
   * @brief Serialize SDK calls independently of streaming and HTTP.
   */
  struct manager_t::impl {
    factory_t factory;  ///< Creates the worker-owned SDK connection.
    std::mutex mutex;  ///< Protects stream registry and pending request.
    std::condition_variable wake;  ///< Setup, stop and periodic work.
    std::map<uint32_t, std::shared_ptr<stream_t>> streams;  ///< Running streams.
    std::unique_ptr<request_t> pending;  ///< At most one queued exchange.
    bool busy = false;  ///< One selected exporter per service.
    bool stopped = false;  ///< Host shutdown requested.
    std::thread thread;  ///< Optional lazy worker.

    ~impl() {
      stop();
    }

    /**
     * @brief Signal cancellation and join outside the registry lock.
     */
    void stop() {
      {
        std::lock_guard lock(mutex);
        stopped = true;
        for (auto &[id, stream] : streams) {
          stream->alive = false;
        }
      }
      wake.notify_all();
      if (thread.joinable()) {
        thread.join();
      }
    }

    /**
     * @brief Own each SDK handle on a single thread.
     */
    void run() {
      for (;;) {
        std::unique_ptr<request_t> request;
        {
          std::unique_lock lock(mutex);
          wake.wait(lock, [&] {
            return stopped || pending;
          });
          if (stopped && !pending) {
            return;
          }
          request = std::move(pending);
        }
        bool replied = false;
        try {
          if (!request->stream->alive) {
            throw std::runtime_error("USB stream ended");
          }
          auto sdk = factory();
          if (!sdk) {
            throw std::runtime_error("KnightBus SDK unavailable");
          }
          uint64_t token = 0;
          while (!token) {
            if (RAND_bytes(reinterpret_cast<unsigned char *>(&token), sizeof(token)) != 1) {
              throw std::runtime_error("USB ownership token unavailable");
            }
          }
          importer_t importer(*sdk, std::to_string(token));
          try {
            auto response = importer.begin(request->request, request->stream->address);
            if (!request->stream->alive) {
              throw std::runtime_error("USB stream ended");
            }
            {
              auto reply = std::move(request->reply);
              replied = true;
              reply(200, std::move(response));
            }
            while (request->stream->alive) {
              importer.poll();
              std::unique_lock lock(mutex);
              wake.wait_for(lock, poll_interval, [&] {
                return !request->stream->alive.load();
              });
            }
          } catch (...) {
            try {
              importer.stop();
            } catch (const std::exception &) {}
            throw;
          }
          importer.stop();
        } catch (const std::exception &error) {
          BOOST_LOG(warning) << "KnightBus: " << error.what();
          if (!replied) {
            request->reply(503, {{"error", "USB importer unavailable; see Sunshine logs"}});
          }
        }
        {
          std::lock_guard lock(mutex);
          busy = false;
        }
      }
    }
  };

  namespace {
    /**
     * @brief Access the lazy process-scoped importer.
     * @return Process importer.
     */
    manager_t &worker() {
      static manager_t value([] {
        return std::make_unique<sdk_t>();
      });
      return value;
    }
  }  // namespace

  manager_t::manager_t(factory_t factory):
      state(std::make_unique<impl>()) {
    state->factory = std::move(factory);
  }

  manager_t::~manager_t() = default;

  bool enabled() {
#ifdef _WIN32
    return config::usb.enabled;
#else
    return false;
#endif
  }

  void manager_t::stream_started(uint32_t id, const std::string &certificate, const std::string &address) {
    if (certificate.empty()) {
      return;
    }
    auto stream = std::make_shared<stream_t>();
    stream->certificate = certificate;
    stream->address = net::addr_to_normalized_string(boost::asio::ip::make_address(address));
    auto &w = *state;
    std::lock_guard lock(w.mutex);
    if (auto old = w.streams.find(id); old != w.streams.end()) {
      old->second->alive = false;
      w.wake.notify_all();
    }
    w.streams[id] = std::move(stream);
  }

  void manager_t::stream_stopped(uint32_t id) {
    auto &w = *state;
    std::lock_guard lock(w.mutex);
    if (auto found = w.streams.find(id); found != w.streams.end()) {
      found->second->alive = false;
      w.streams.erase(found);
      w.wake.notify_all();
    }
  }

  void manager_t::setup(const std::string &certificate, const std::string &address, json request, std::function<void(int, json)> reply) {
    if (!valid_request(request)) {
      reply(400, {{"error", "USB setup disabled or invalid"}});
      return;
    }
    const auto normalized_address = net::addr_to_normalized_string(boost::asio::ip::make_address(address));
    auto &w = *state;
    std::lock_guard lock(w.mutex);
    std::shared_ptr<stream_t> owner;
    for (const auto &[id, stream] : w.streams) {
      if (stream->certificate == certificate && stream->address == normalized_address && stream->alive) {
        if (owner) {
          reply(409, {{"error", "Ambiguous streaming session"}});
          return;
        }
        owner = stream;
      }
    }
    if (!owner || w.stopped || w.busy) {
      reply(409, {{"error", "No eligible USB streaming session"}});
      return;
    }
    if (!w.thread.joinable()) {
      w.thread = std::thread([&w] {
        w.run();
      });
    }
    w.busy = true;
    w.pending = std::make_unique<request_t>(request_t {owner, std::move(request), std::move(reply)});
    w.wake.notify_all();
  }

  void manager_t::shutdown() {
    state->stop();
  }

  void stream_started(uint32_t id, const std::string &certificate, const std::string &address) {
    if (enabled()) {
      worker().stream_started(id, certificate, address);
    }
  }

  void stream_stopped(uint32_t id) {
    worker().stream_stopped(id);
  }

  void setup(const std::string &certificate, const std::string &address, json request, std::function<void(int, json)> reply) {
    if (!enabled()) {
      reply(503, {{"error", "USB importer disabled"}});
      return;
    }
    worker().setup(certificate, address, std::move(request), std::move(reply));
  }

  void shutdown() {
    worker().shutdown();
  }
}  // namespace knightbus
