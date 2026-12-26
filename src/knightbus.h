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
   * @brief Serialize importer work independently of streaming threads.
   */
  class manager_t {
  public:
    using ready_t = std::function<bool(json)>;  ///< Send the local identity once before attachment.
    using cancelled_t = std::function<bool()>;  ///< Check current stream ownership.
    using serve_t = std::function<void(const json &, const std::string &, const ready_t &, const cancelled_t &)>;  ///< Synchronous SDK operation.
    using authorize_t = std::function<bool(const std::string &)>;  ///< Current paired-client authorization.
    /**
     * @brief Construct a lazy importer worker.
     * @param serve Forward a paired stream until cancellation.
     * @param authorize Check whether the stream owner's certificate remains authorized.
     */
    manager_t(serve_t serve, authorize_t authorize);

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
