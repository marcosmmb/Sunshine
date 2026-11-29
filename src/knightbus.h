/**
 * @file src/knightbus.h
 * @brief Optional KnightBus importer control.
 */
#pragma once

// standard includes
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>

// lib includes
#include <nlohmann/json.hpp>

namespace knightbus {
  using json = nlohmann::json;  ///< SDK management JSON.
  using setup_t = std::function<void(const std::string &, const std::string &, json, std::function<void(int, json)>)>;  ///< Paired exchange dispatch.
  constexpr int protocol_version = 1;  ///< Client identity exchange version.
  constexpr uint16_t usb_port = 3337;  ///< Exporter USB transport port.
  constexpr uint16_t control_port = 3338;  ///< Exporter management port.
  constexpr std::size_t max_request_bytes = 64 * 1024;  ///< Bounded identity exchange.

  /**
   * @brief Injectable management interface; never carries USB transfers.
   */
  class control_t {
  public:
    /**
     * @brief Release the control connection.
     */
    virtual ~control_t() = default;
    /**
     * @brief Execute a bounded SDK request.
     * @param request Management request.
     * @return Decoded reply.
     */
    virtual json call(const json &request) = 0;
    /**
     * @brief Query the local service identity and role.
     * @return Service status.
     */
    json status();
    /**
     * @brief Enroll a peer's public identity.
     * @param identity Certificate and fingerprint.
     */
    void pair(const json &identity);
    /**
     * @brief Lease an idle importer.
     * @param identity Exporter identity.
     * @param address Exporter address.
     * @param token Owner token.
     */
    void lease(const json &identity, const std::string &address, const std::string &token);
    /**
     * @brief Renew importer ownership.
     * @param token Owner token.
     */
    void renew(const std::string &token);
    /**
     * @brief Release importer ownership.
     * @param token Owner token.
     */
    void release(const std::string &token);
    /**
     * @brief List exporter-approved devices.
     * @return Authorized device inventory.
     */
    json devices();
    /**
     * @brief Attach one approved device.
     * @param key Device identity and generation.
     * @return Attachment state.
     */
    json attach(const json &key);
    /**
     * @brief Read an attachment's state.
     * @param id Session epoch and serial.
     * @return Attachment state.
     */
    json session(const json &id);
  };

  /**
   * @brief Own one stream's importer selection.
   */
  class importer_t {
  public:
    using clock_t = std::function<std::chrono::steady_clock::time_point()>;  ///< Monotonic lease clock.
    /**
     * @brief Bind a control connection and a fresh ownership token.
     * @param control Serialized SDK connection.
     * @param token Random ownership token.
     * @param now Monotonic clock.
     */
    importer_t(control_t &control, std::string token, clock_t now = std::chrono::steady_clock::now);
    /**
     * @brief Enroll the exporter and reserve an idle importer.
     * @param request Paired identity exchange.
     * @param address Authenticated stream address.
     * @return Nonce and importer identity.
     */
    json begin(const json &request, const std::string &address);
    /**
     * @brief Renew ownership and reconcile exporter-approved devices.
     */
    void poll();
    /**
     * @brief Release this activity without touching standalone imports.
     */
    void stop();

  private:
    /**
     * @brief Renew before another bounded SDK call can approach expiry.
     */
    void renew();
    clock_t now;  ///< Monotonic lease clock.
    std::chrono::steady_clock::time_point renewed;  ///< Conservative renewal start time.
    control_t &control;  ///< Serialized SDK connection.
    std::string token;  ///< Application ownership token.
    bool owned = false;  ///< Includes ambiguous lease creation.
    json attempted = json::array();  ///< Keys already attempted during this activity.
    json sessions = json::array();  ///< Attachments owned by this activity.
  };

  /**
   * @brief Serialize importer work independently of streaming threads.
   */
  class manager_t {
  public:
    using factory_t = std::function<std::unique_ptr<control_t>()>;  ///< Worker-owned connection factory.
    /**
     * @brief Construct a lazy importer worker.
     * @param factory Worker-owned SDK connection factory.
     */
    explicit manager_t(factory_t factory);
    /**
     * @brief Stop the worker and release its resources.
     */
    ~manager_t();
    /**
     * @brief Record one authenticated running stream.
     * @param id Stream incarnation.
     * @param certificate Paired client certificate.
     * @param address Stream peer address.
     */
    void stream_started(uint32_t id, const std::string &certificate, const std::string &address);
    /**
     * @brief Cancel the matching stream incarnation.
     * @param id Stream incarnation.
     */
    void stream_stopped(uint32_t id);
    /**
     * @brief Queue an exchange only for its unique running owner.
     * @param certificate Paired client certificate.
     * @param address Request peer address.
     * @param request Identity exchange.
     * @param reply HTTP completion callback.
     */
    void setup(const std::string &certificate, const std::string &address, json request, std::function<void(int, json)> reply);
    /**
     * @brief Cancel all work and wait for bounded SDK calls to finish.
     */
    void shutdown();

  private:
    struct impl;  ///< Worker state.
    std::unique_ptr<impl> state;  ///< Owned registry and worker.
  };

  /**
   * @brief Validate the exchange before invoking the SDK.
   * @param request Identity exchange.
   * @return Whether all required fields are valid.
   */
  bool valid_request(const json &request);
  /**
   * @brief Whether this build and configuration allow importer setup.
   * @return Whether USB setup is enabled.
   */
  bool enabled();
  /**
   * @brief Record an authenticated running stream.
   * @param id Stream incarnation.
   * @param certificate Paired client certificate.
   * @param address Stream peer address.
   */
  void stream_started(uint32_t id, const std::string &certificate, const std::string &address);
  /**
   * @brief Cancel USB work as soon as its stream stops.
   * @param id Stream incarnation.
   */
  void stream_stopped(uint32_t id);
  /**
   * @brief Queue setup; callback receives an HTTP status and JSON response.
   * @param certificate Paired client certificate.
   * @param address Request peer address.
   * @param request Identity exchange.
   * @param reply HTTP completion callback.
   */
  void setup(const std::string &certificate, const std::string &address, json request, std::function<void(int, json)> reply);
  /**
   * @brief Stop the importer worker before host shutdown.
   */
  void shutdown();
}  // namespace knightbus
