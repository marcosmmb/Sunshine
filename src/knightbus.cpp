/**
 * @file src/knightbus.cpp
 * @brief Stream lifecycle adapter for the KnightBus management SDK.
 */
// standard includes
#include <atomic>
#include <chrono>
#include <future>
#include <map>
#include <mutex>
#include <system_error>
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
    constexpr std::size_t setup_fields = 5;  ///< Required version, nonce, exporter, usb_port and control_port fields.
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

  }  // namespace

  bool valid_request(const json &request) {
    // The SDK verifies the certificate and fingerprint before enrollment.
    // Sunshine bounds the envelope and fixes both destinations to the stream peer.
    // The optional storage flag requires an explicit acknowledgement. A
    // client must never unmount its disk based on an ordinary USB reply.
    const bool storage = request.contains("storage");
    if (!request.is_object() || request.size() != setup_fields + storage || (storage && request.at("storage") != true)) {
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

  namespace {
    /**
     * @brief A running stream and its cancellation signal.
     */
    struct stream_t {
      std::string certificate;  ///< Authenticated client certificate.
      std::string address;  ///< Actual stream peer address.
      std::atomic_bool alive = true;  ///< Cleared without waiting for SDK calls.
    };

  }  // namespace

  /**
   * @brief Serialize SDK calls independently of streaming and HTTP.
   */
  struct manager_t::impl {
    serve_t serve;  ///< Import on the worker for one authorized stream.
    authorize_t authorize;  ///< Rechecks the owner's current pairing authorization.
    std::mutex mutex;  ///< Protects the stream registry and worker reservation.
    std::map<uint32_t, std::shared_ptr<stream_t>> streams;  ///< Running streams.
    bool stopped = false;  ///< Host shutdown requested.
    std::future<void> task;  ///< Reserved until all USB resources are released.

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
      std::future<void> pending;
      {
        std::lock_guard lock(mutex);
        stopped = true;
        for (auto &[id, stream] : streams) {
          stream->alive = false;
        }
        pending = std::move(task);
      }
      if (pending.valid()) {
        pending.wait();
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
     * @brief Publish an identity only while the same stream remains authorized.
     * @param stream Original stream incarnation.
     * @param body Validated exchange from its paired client.
     * @param reply One-shot HTTP completion, released before attachment.
     */
    void run(std::shared_ptr<stream_t> stream, json body, reply_t reply) {
      const auto revoked = [&] {
        return cancelled(*stream);
      };
      try {
        if (serve && !revoked()) {
          const auto ready = [&](json identity) {
            if (revoked() || !reply) {
              return false;
            }
            json response = {{"version", protocol_version}, {"nonce", body.at("nonce")}, {"importer", std::move(identity)}};
            if (body.contains("storage")) {
              response["storage"] = true;
            }
            std::exchange(reply, {})(200, std::move(response));
            return true;
          };
          serve(body.at("exporter"), stream->address, ready, revoked);
        }
      } catch (const std::exception &error) {
        BOOST_LOG(warning) << "KnightBus: " << error.what();
      }
      if (reply) {
        reply(503, {{"error", "USB importer unavailable; see Sunshine logs"}});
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
      if (!owner || stopped || (task.valid() && task.wait_for(std::chrono::seconds::zero()) != std::future_status::ready)) {
        return "No eligible USB streaming session";
      }
      // Keep the HTTP callback available if the OS cannot start a worker.
      try {
        task = std::async(std::launch::async, &impl::run, this, std::move(owner), std::move(body), reply);
      } catch (const std::system_error &) {
        return "USB worker unavailable";
      }
      return nullptr;
    }
  };

  namespace {
    /** @brief Build the import operation only on supported hosts. */
    manager_t::serve_t importer() {
#ifdef SUNSHINE_KNIGHTBUS
      return [](const json &peer, const std::string &address, const manager_t::ready_t &ready, const manager_t::cancelled_t &cancelled) {
        sdk::session session;
        const auto library = platf::appdata().parent_path() / "tools" / "knightbus" / "knightbus.dll";
        session.open(library, KB_IMPORT, "Sunshine");
        const auto publish = [&](const std::string &identity) {
          return ready(json::parse(identity));
        };
        const auto report = [](KbStatus status) {
          if (status == KB_OK) {
            BOOST_LOG(info) << "KnightBus USB device attached";
          } else {
            BOOST_LOG(warning) << "KnightBus USB device error " << status;
          }
        };
        session.serve(peer.dump(), address, usb_port, control_port, publish, cancelled, report);
      };
#else
      return {};
#endif
    }

    /**
     * @brief Access the lazy process-scoped importer.
     * @return Process importer.
     */
    manager_t &worker() {
      static manager_t value(importer(), nvhttp::is_client_authorized);
      return value;
    }
  }  // namespace

  manager_t::manager_t(serve_t serve, authorize_t authorize):
      state(std::make_unique<impl>()) {
    state->serve = std::move(serve);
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
    if (request.contains("storage") && !config::usb.storage) {
      reply(403, {{"error", "USB storage requests are disabled"}});
      return;
    }
    boost::system::error_code error;
    const auto ip = boost::asio::ip::make_address(address, error);
    if (error || ip.is_unspecified() || ip.is_multicast()) {
      reply(400, {{"error", "Invalid USB peer address"}});
      return;
    }
    const auto normalized_address = net::addr_to_normalized_string(ip);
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
