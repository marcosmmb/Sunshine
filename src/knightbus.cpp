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

// local includes
#include "config.h"
#include "knightbus.h"
#include "logging.h"
#include "network.h"
#include "nvhttp.h"
#include "platform/common.h"
#ifdef SUNSHINE_KNIGHTBUS
  #include <knightbus.hpp>
#endif

namespace knightbus {
  namespace {
    constexpr auto poll_interval = std::chrono::seconds(2);  ///< Application-driven activity heartbeat.
    constexpr std::size_t setup_fields = 5;  ///< Version, nonce, exporter and two ports.
    constexpr std::size_t identity_hex_bytes = 64;  ///< SHA-256 fingerprint/nonce text width.
    constexpr std::size_t max_certificate_bytes = 16 * 1024;  ///< Bounded public identity envelope.

    /**
     * @brief Validate canonical hex in the application exchange envelope.
     * @param value Encoded bytes.
     * @return Whether the text is nonempty, even-width lowercase hex.
     */
    bool canonical_hex(const std::string &value) {
      return !value.empty() && value.size() % 2 == 0 &&
             value.find_first_not_of("0123456789abcdef") == std::string::npos;
    }

#ifdef SUNSHINE_KNIGHTBUS
    constexpr uint64_t timeout_ms = 2000;  ///< Per-operation SDK deadline, including pacing.

    /**
     * @brief Adapt application JSON to the shared KnightBus activity SDK.
     */
    class sdk_t: public control_t {
      sdk::client client;  ///< Shared loader, connection and response ownership.

    public:
      /**
       * @brief Open the shared KnightBus service through Sunshine's private SDK library.
       */
      sdk_t() {
        client.open(platf::appdata().parent_path() / "tools" / "knightbus" / "knightbus.dll", R"(\\.\pipe\knightbus-control)");
      }

      /**
       * @brief Run a cancellable activity operation off streaming and HTTP threads.
       * @param request Activity request.
       * @param cancelled Stream cancellation predicate.
       * @return Decoded activity snapshot.
       */
      json call(const json &request, const std::function<bool()> &cancelled) override {
        return json::parse(client.activity(request.dump(), timeout_ms, cancelled));
      }
    };
#endif
  }  // namespace

  bool valid_request(const json &request) {
    try {
      const auto nonce = request.at("nonce").get<std::string>();
      const auto &identity = request.at("exporter");
      const auto certificate = identity.at("certificate").get<std::string>();
      const auto fingerprint = identity.at("fingerprint").get<std::string>();
      // Cryptographic identity validation belongs to the SDK and occurs before
      // enrollment. This check bounds the unauthenticated application envelope.
      return request.is_object() && request.size() == setup_fields && request.at("version") == protocol_version &&
             nonce.size() == identity_hex_bytes && canonical_hex(nonce) &&
             request.at("usb_port") == usb_port && request.at("control_port") == control_port &&
             certificate.size() <= max_certificate_bytes * 2 && canonical_hex(certificate) &&
             fingerprint.size() == identity_hex_bytes && canonical_hex(fingerprint);
    } catch (const std::exception &) {
      return false;
    }
  }

  importer_t::importer_t(control_t &control, std::function<bool()> cancelled):
      control(control),
      cancelled(std::move(cancelled)) {}

  json importer_t::begin(const json &request, const std::string &address) {
    if (owned || !valid_request(request)) {
      throw std::invalid_argument("Invalid USB setup");
    }
    const auto ip = boost::asio::ip::make_address(address);
    if (ip.is_unspecified() || ip.is_multicast()) {
      throw std::invalid_argument("Invalid exporter address");
    }
    const auto target = net::addr_to_url_escaped_string(ip) + ":";
    owned = true;
    const auto result = control.call({{"operation", "begin_import"}, {"peer", request.at("exporter")}, {"usb", target + std::to_string(usb_port)}, {"control", target + std::to_string(control_port)}}, cancelled);
    return {{"version", protocol_version}, {"nonce", request.at("nonce")}, {"importer", result.at("identity")}};
  }

  void importer_t::poll() {
    if (owned) {
      control.call({{"operation", "poll"}}, cancelled);
    }
  }

  void importer_t::stop() {
    if (owned) {
      control.call({{"operation", "stop"}}, {});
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
    authorize_t authorize;  ///< Rechecks the owner's current pairing authorization.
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
        auto cancelled = [&] {
          if (!request->stream->alive || !authorize(request->stream->certificate)) {
            request->stream->alive = false;
            return true;
          }
          return false;
        };
        try {
          if (cancelled()) {
            throw std::runtime_error("USB stream ended or authorization revoked");
          }
          auto sdk = factory();
          if (!sdk) {
            throw std::runtime_error("KnightBus SDK unavailable");
          }
          importer_t importer(*sdk, cancelled);
          try {
            auto response = importer.begin(request->request, request->stream->address);
            if (cancelled()) {
              throw std::runtime_error("USB stream ended or authorization revoked");
            }
            {
              auto reply = std::move(request->reply);
              replied = true;
              reply(200, std::move(response));
            }
            while (!cancelled()) {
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
      static manager_t value([]() -> std::unique_ptr<control_t> {
#ifdef SUNSHINE_KNIGHTBUS
        return std::make_unique<sdk_t>();
#else
        return nullptr;
#endif
      },
                             nvhttp::is_client_authorized);
      return value;
    }
  }  // namespace

  manager_t::manager_t(factory_t factory, authorize_t authorize):
      state(std::make_unique<impl>()) {
    state->factory = std::move(factory);
    state->authorize = std::move(authorize);
  }

  manager_t::~manager_t() = default;

  bool enabled() {
#ifdef SUNSHINE_KNIGHTBUS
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
