/**
 * @file src/knightbus.cpp
 * @brief Stream lifecycle adapter for the KnightBus management SDK.
 */
// standard includes
#include <atomic>
#include <condition_variable>
#include <map>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <thread>
#include <utility>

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
  // lib includes
  #include <knightbus.hpp>
#endif

namespace knightbus {
  namespace {
    constexpr std::size_t setup_fields = 5;  ///< Only version, nonce, exporter, usb_port and control_port are accepted.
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
    /** @brief Adapt the paired streaming connection to a managed SDK session. */
    class sdk_t: public control_t {
      sdk::session session;  ///< Releases the importer even after partial setup.

    public:
      /** @brief Load the bundled runtime on the USB worker. */
      sdk_t() {
        const auto library = platf::appdata().parent_path() / "tools" / "knightbus" / "knightbus.dll";
        session.open(library, KB_IMPORT, "Sunshine");
      }

      /** @inheritdoc */
      json begin(const json &peer, const std::string &address, const std::function<bool()> &cancelled) override {
        return json::parse(session.begin_import(peer.dump(), address, usb_port, control_port, cancelled));
      }

      /** @inheritdoc */
      void run(const std::function<bool()> &cancelled) override {
        session.run_import(cancelled, [](const std::string &status) {
          for (const auto &device : json::parse(status)) {
            if (!device.at("error").is_null()) {
              BOOST_LOG(warning) << "KnightBus USB " << device.at("state").get<std::string>() << ", SDK error " << device.at("error").get<int>();
            } else if (device.at("state") == "active") {
              BOOST_LOG(info) << "KnightBus USB device attached";
            }
          }
        });
      }
    };
#endif
  }  // namespace

  bool valid_request(const json &request) {
    // The SDK verifies the certificate and fingerprint before enrollment.
    // Sunshine bounds the envelope and fixes both destinations to the stream peer.
    if (!request.is_object() || request.size() != setup_fields) {
      return false;
    }
    try {
      if (request.at("version") != protocol_version || request.at("usb_port") != usb_port || request.at("control_port") != control_port) {
        return false;
      }

      const auto &nonce = request.at("nonce").get_ref<const std::string &>();
      const auto &identity = request.at("exporter");
      const auto &certificate = identity.at("certificate").get_ref<const std::string &>();
      const auto &fingerprint = identity.at("fingerprint").get_ref<const std::string &>();
      return nonce.size() == identity_hex_bytes && canonical_hex(nonce) &&
             fingerprint.size() == identity_hex_bytes && canonical_hex(fingerprint) &&
             certificate.size() <= max_certificate_bytes * 2 && canonical_hex(certificate);
    } catch (const json::exception &) {
      return false;
    }
  }

  importer_t::importer_t(control_t &control, std::function<bool()> cancelled):
      control(control),
      cancelled(std::move(cancelled)) {}

  json importer_t::begin(const json &request, const std::string &address) {
    if (started || !valid_request(request)) {
      throw std::invalid_argument("Invalid USB setup");
    }
    const auto ip = boost::asio::ip::make_address(address);
    if (ip.is_unspecified() || ip.is_multicast()) {
      throw std::invalid_argument("Invalid exporter address");
    }
    auto identity = control.begin(request.at("exporter"), address, cancelled);
    started = true;
    return {
      {"version", protocol_version},
      {"nonce", request.at("nonce")},
      {"importer", std::move(identity)}
    };
  }

  void importer_t::run() {
    if (!started) {
      throw std::logic_error("Missing USB setup");
    }
    control.run(cancelled);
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
      json body;  ///< Public identity exchange.
      reply_t reply;  ///< HTTP completion.

      /**
       * @brief Release the HTTP response immediately, even if the callback throws.
       * @param status HTTP status.
       * @param response Setup result or public error.
       * @return Whether the callback accepted the response.
       */
      bool complete(int status, json response) {
        auto send = std::exchange(reply, {});
        try {
          send(status, std::move(response));
          return true;
        } catch (const std::exception &error) {
          BOOST_LOG(warning) << "KnightBus reply failed: " << error.what();
          return false;
        }
      }
    };

  }  // namespace

  /**
   * @brief Serialize SDK calls independently of streaming and HTTP.
   */
  struct manager_t::impl {
    factory_t factory;  ///< Creates the worker-owned SDK connection.
    authorize_t authorize;  ///< Rechecks the owner's current pairing authorization.
    std::mutex mutex;  ///< Protects the stream registry and worker reservation.
    std::condition_variable wake;  ///< Setup, stop and periodic work.
    std::map<uint32_t, std::shared_ptr<stream_t>> streams;  ///< Running streams.
    std::optional<request_t> current;  ///< Reserved from admission through SDK cleanup. Only the worker consumes it.
    bool stopped = false;  ///< Host shutdown requested.
    std::thread thread;  ///< Optional lazy worker.

    /**
     * @brief Join the worker before destroying its registry.
     */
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
     * @brief Check both stream lifetime and pairing, including between SDK operations.
     * @param stream Original stream, even if the same ID has since been reused.
     * @return Whether this stream has permanently lost ownership.
     */
    bool cancelled(stream_t &stream) const {
      if (stream.alive && !authorize(stream.certificate)) {
        stream.alive = false;
      }
      // A stream can stop while the pairing database is being checked.
      return !stream.alive;
    }

    /**
     * @brief Bind a USB session to its stream and publish its identity before attachment.
     * @param request Exclusive worker request. No registry lock is held during SDK calls or replies.
     */
    void serve(request_t &request) {
      auto &stream = *request.stream;
      auto is_cancelled = [&] {
        return cancelled(stream);
      };
      if (is_cancelled()) {
        throw std::runtime_error("USB stream ended or authorization revoked");
      }
      auto sdk = factory();
      if (!sdk) {
        throw std::runtime_error("KnightBus SDK unavailable");
      }

      importer_t importer(*sdk, is_cancelled);
      auto response = importer.begin(request.body, stream.address);
      if (is_cancelled()) {
        throw std::runtime_error("USB stream ended or authorization revoked");
      }
      if (!request.complete(200, std::move(response))) {
        return;
      }

      importer.run();
    }

    /**
     * @brief Process one request at a time, draining a queued reply even on shutdown.
     */
    void run() {
      std::unique_lock lock(mutex);
      for (;;) {
        wake.wait(lock, [&] {
          return stopped || current;
        });
        if (!current) {
          return;
        }

        lock.unlock();
        try {
          serve(*current);
        } catch (const std::exception &error) {
          BOOST_LOG(warning) << "KnightBus: " << error.what();
          if (current->reply) {
            current->complete(503, {{"error", "USB importer unavailable; see Sunshine logs"}});
          }
        }
        lock.lock();
        current.reset();
      }
    }

    /**
     * @brief Reserve the worker for exactly one live stream matching the authenticated peer.
     * @param certificate Paired client certificate.
     * @param address Normalized request address.
     * @param body Setup payload, consumed on success.
     * @param reply Completion callback, consumed on success.
     * @return A conflict message or null on success.
     */
    const char *enqueue(const std::string &certificate, const std::string &address, json &body, reply_t &reply) {
      std::lock_guard lock(mutex);
      std::shared_ptr<stream_t> owner;
      for (const auto &[id, stream] : streams) {
        if (!stream->alive || stream->certificate != certificate || stream->address != address) {
          continue;
        }
        if (owner) {
          return "Ambiguous streaming session";
        }
        owner = stream;
      }
      if (!owner || stopped || current) {
        return "No eligible USB streaming session";
      }
      if (!thread.joinable()) {
        thread = std::thread(&impl::run, this);
      }
      current.emplace(std::move(owner), std::move(body), std::move(reply));
      wake.notify_one();
      return nullptr;
    }
  };

  namespace {
    /**
     * @brief Open the production SDK on the importer thread.
     * @return An activity connection, or null on unsupported builds.
     */
    std::unique_ptr<control_t> open_sdk() {
#ifdef SUNSHINE_KNIGHTBUS
      return std::make_unique<sdk_t>();
#else
      return nullptr;
#endif
    }

    /**
     * @brief Access the lazy process-scoped importer.
     * @return Process importer.
     */
    manager_t &worker() {
      static manager_t value(open_sdk, nvhttp::is_client_authorized);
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
    std::lock_guard lock(state->mutex);
    if (auto old = state->streams.find(id); old != state->streams.end()) {
      old->second->alive = false;
    }
    state->streams[id] = std::move(stream);
  }

  void manager_t::stream_stopped(uint32_t id) {
    std::lock_guard lock(state->mutex);
    if (auto found = state->streams.find(id); found != state->streams.end()) {
      found->second->alive = false;
      state->streams.erase(found);
    }
  }

  void manager_t::setup(const std::string &certificate, const std::string &address, json request, reply_t reply) {
    if (!valid_request(request)) {
      reply(400, {{"error", "USB setup disabled or invalid"}});
      return;
    }
    const auto normalized_address = net::addr_to_normalized_string(boost::asio::ip::make_address(address));
    if (const auto conflict = state->enqueue(certificate, normalized_address, request, reply)) {
      reply(409, {{"error", conflict}});
    }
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

  void setup(const std::string &certificate, const std::string &address, json request, reply_t reply) {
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
