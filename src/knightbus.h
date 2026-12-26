/**
 * @file src/knightbus.h
 * @brief Optional KnightBus importer control.
 */
#pragma once

// standard includes
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

// lib includes
#include <nlohmann/json.hpp>

namespace knightbus {
  using json = nlohmann::json;  ///< Application identity exchange.
  using reply_t = std::function<void(int, json)>;  ///< Complete a setup request once and release its response.
  constexpr int protocol_version = 1;  ///< Client identity exchange version.
  constexpr uint16_t usb_port = 3337;  ///< Exporter USB transport port.
  constexpr uint16_t control_port = 3338;  ///< Exporter management port.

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
     * @brief Reserve the importer for the authenticated exporter.
     * @param peer Public identity supplied by the paired client.
     * @param address Numeric stream address.
     * @param cancelled Stream cancellation and authorization check.
     * @return Local public identity.
     */
    virtual json begin(const json &peer, const std::string &address, const std::function<bool()> &cancelled) = 0;

    /**
     * @brief Forward devices until the stream ends or loses authorization.
     * @param cancelled Stream cancellation and authorization check.
     */
    virtual void run(const std::function<bool()> &cancelled) = 0;
  };

  /**
   * @brief Own one stream's importer selection.
   */
  class importer_t {
  public:
    /**
     * @brief Bind an activity connection and its application cancellation signal.
     * @param control Serialized SDK connection.
     * @param cancelled Stream cancellation predicate.
     */
    explicit importer_t(control_t &control, std::function<bool()> cancelled = {});
    importer_t(const importer_t &) = delete;  ///< An activity has a single owner.
    importer_t &operator=(const importer_t &) = delete;  ///< Ownership cannot be reassigned.

    /**
     * @brief Enroll the exporter and reserve an idle importer.
     * @param request Paired identity exchange.
     * @param address Authenticated stream address.
     * @return Nonce and importer identity.
     */
    json begin(const json &request, const std::string &address);

    /**
     * @brief Hand the active stream to the SDK after sending the reply.
     */
    void run();

  private:
    control_t &control;  ///< Serialized SDK activity connection.
    std::function<bool()> cancelled;  ///< Application liveness signal.
    bool started = false;  ///< A connection can serve only one exchange.
  };

  /**
   * @brief Serialize importer work independently of streaming threads.
   */
  class manager_t {
  public:
    using factory_t = std::function<std::unique_ptr<control_t>()>;  ///< Worker-owned connection factory.
    using authorize_t = std::function<bool(const std::string &)>;  ///< Current paired-client authorization.
    /**
     * @brief Construct a lazy importer worker.
     * @param factory Worker-owned SDK connection factory.
     * @param authorize Check whether the stream owner's certificate remains authorized.
     */
    manager_t(factory_t factory, authorize_t authorize);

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
    void setup(const std::string &certificate, const std::string &address, json request, reply_t reply);

    /**
     * @brief Cancel all work and wait for bounded SDK calls to finish.
     */
    void shutdown();

  private:
    struct impl;  ///< Worker state.
    std::unique_ptr<impl> state;  ///< Owned registry and worker.
  };

  /**
   * @brief Validate the bounded exchange envelope before invoking SDK identity validation.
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
  void setup(const std::string &certificate, const std::string &address, json request, reply_t reply);

  /**
   * @brief Stop the importer worker before host shutdown.
   */
  void shutdown();
}  // namespace knightbus
