/**
 * @file src/knightbus_http.h
 * @brief HTTPS transport for the KnightBus identity exchange.
 */
#pragma once

// standard includes
#include <functional>
#include <string>
#include <utility>

// local includes
#include "knightbus.h"
#include "network.h"
#include "nvhttp.h"

namespace knightbus {
  using setup_t = std::function<void(const std::string &, const std::string &, json, reply_t)>;  ///< Dispatch a paired exchange.

  /**
   * @brief Register the paired USB endpoint without blocking HTTPS on SDK operations.
   * @param server Sunshine's HTTPS listener.
   * @param dispatch Setup handler for an authorized request.
   */
  inline void configure_http(SimpleWeb::ServerBase<nvhttp::SunshineHTTPS> &server, setup_t dispatch = setup) {
    server.resource["^/knightbus/session$"]["POST"] = [dispatch = std::move(dispatch)](auto response, auto request) {
      auto reply = [response](int status, const json &body) {
        const auto content = body.dump();
        // Simple-Web-Server omits Content-Length on close. Frame the JSON before TLS shutdown.
        response->close_connection_after_response = true;
        response->write(
          static_cast<SimpleWeb::StatusCode>(status),
          content,
          {{"Content-Type", "application/json"},
           {"Cache-Control", "no-store"},
           {"Content-Length", std::to_string(content.size())},
           {"Connection", "close"}}
        );
      };

      const auto certificate = nvhttp::client_certificate(*request);
      if (!nvhttp::is_client_authorized(certificate)) {
        reply(403, {{"error", "Paired client required"}});
        return;
      }
      if (request->content.size() > nvhttp::MAX_HTTPS_REQUEST_BYTES) {
        reply(413, {{"error", "USB request too large"}});
        return;
      }
      auto body = json::parse(request->content.string(), nullptr, false);
      if (body.is_discarded()) {
        reply(400, {{"error", "Invalid USB request"}});
        return;
      }
      const auto address = net::addr_to_normalized_string(request->remote_endpoint().address());
      dispatch(certificate, address, std::move(body), std::move(reply));
    };
  }
}  // namespace knightbus
