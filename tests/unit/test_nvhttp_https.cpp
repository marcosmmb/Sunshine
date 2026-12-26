/**
 * @file tests/unit/test_nvhttp_https.cpp
 * @brief Verify HTTPS callbacks retain the guard protecting server lifetime.
 */

// test includes
#include "../tests_common.h"

// standard includes
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <future>
#include <thread>

// lib includes
#include <nlohmann/json.hpp>

// local includes
#include <src/config.h>
#include <src/crypto.h>
#include <src/knightbus_http.h>
#include <src/nvhttp.h>

namespace {
  using namespace std::chrono_literals;
  using boost::asio::ip::tcp;

  /**
   * @brief Run real HTTPS callbacks against an isolated loopback listener.
   */
  struct HttpsHandlerLifetimeTest: BaseTest {
    /**
     * @brief Create credentials and start the production HTTPS accept handler.
     */
    void SetUp() override {
      BaseTest::SetUp();
      const auto credentials = crypto::gen_creds("Sunshine HTTPS lifetime test", 2048);
      certificate_file = std::filesystem::path {SUNSHINE_TEST_BIN_DIR} / "https_lifetime_cert.pem";
      private_key_file = std::filesystem::path {SUNSHINE_TEST_BIN_DIR} / "https_lifetime_key.pem";
      std::ofstream {certificate_file} << credentials.x509;
      std::ofstream {private_key_file} << credentials.pkey;

      server = nvhttp::test_support::make_https_server(certificate_file.string(), private_key_file.string(), handler_scope);
      server->io_service = std::make_shared<boost::asio::io_context>();
      server->config.address = "127.0.0.1";
      server->config.port = 0;
      server->start([this](unsigned short assigned_port) {
        port = assigned_port;
      });
      server->io_service->poll();
      ASSERT_NE(port, 0);
    }

    /**
     * @brief Drain canceled callbacks and remove the generated credentials.
     */
    void TearDown() override {
      if (server) {
        server->stop();
        server->io_service->restart();
        server->io_service->poll();
        server.reset();
      }
      if (stop_thread.joinable()) {
        stop_thread.join();
      }
      std::error_code cleanup_error;
      std::filesystem::remove(certificate_file, cleanup_error);
      std::filesystem::remove(private_key_file, cleanup_error);
      BaseTest::TearDown();
    }

    /**
     * @brief Check that stopping the scope runner waits until the error callback exits.
     *
     * @param callback_error Error delivered by the real accept or TLS handshake operation.
     */
    void check_handler_guard(const boost::system::error_code &callback_error) {
      EXPECT_TRUE(callback_error);
      ++error_callbacks;
      std::promise<void> stopping;
      auto stopping_future = stopping.get_future();
      std::promise<void> stopped;
      stopped_future = stopped.get_future();
      stop_thread = std::jthread([this, stopping = std::move(stopping), stopped = std::move(stopped)]() mutable {
        stopping.set_value();
        handler_scope->stop();
        stopped.set_value();
      });
      stopping_future.wait();
      EXPECT_EQ(stopped_future.wait_for(50ms), std::future_status::timeout);
    }

    std::unique_ptr<SimpleWeb::ServerBase<nvhttp::SunshineHTTPS>> server;  ///< Server running production accept and handshake callbacks.
    std::shared_ptr<SimpleWeb::ScopeRunner> handler_scope;  ///< Guard used by the server destructor.
    std::jthread stop_thread;  ///< Concurrent attempt to stop the handler scope.
    std::future<void> stopped_future;  ///< Signals that all callback guards have been released.
    unsigned short port = 0;  ///< Assigned loopback port.
    int error_callbacks = 0;  ///< Number of errors delivered while testing a handler.
    std::filesystem::path certificate_file;  ///< Generated server certificate.
    std::filesystem::path private_key_file;  ///< Generated server private key.
  };

  /**
   * @brief Canceling a pending accept holds the server guard through its error callback.
   */
  TEST_F(HttpsHandlerLifetimeTest, AcceptErrorRetainsGuardUntilCallbackReturns) {
    server->on_error = [this](auto, const auto &callback_error) {
      check_handler_guard(callback_error);
    };
    server->stop();
    server->io_service->run_for(2s);
    ASSERT_EQ(error_callbacks, 1);
    ASSERT_TRUE(stopped_future.valid());
    EXPECT_EQ(stopped_future.wait_for(2s), std::future_status::ready);
  }

  /**
   * @brief A failed TLS handshake holds the server guard through its error callback.
   */
  TEST_F(HttpsHandlerLifetimeTest, HandshakeErrorRetainsGuardUntilCallbackReturns) {
    server->on_error = [this](auto, const auto &callback_error) {
      check_handler_guard(callback_error);
    };
    boost::asio::io_context client_io;
    tcp::socket client {client_io};
    client.connect({boost::asio::ip::address_v4::loopback(), port});
    client.close();
    server->io_service->run_for(2s);
    ASSERT_EQ(error_callbacks, 1);
    ASSERT_TRUE(stopped_future.valid());
    EXPECT_EQ(stopped_future.wait_for(2s), std::future_status::ready);
  }

  /**
   * @brief A stopped server scope prevents a canceled accept from dispatching an error.
   */
  TEST_F(HttpsHandlerLifetimeTest, StoppedScopeSkipsAcceptCallback) {
    server->on_error = [this](auto, const auto &) {
      ++error_callbacks;
    };
    handler_scope->stop();
    server->stop();
    server->io_service->run_for(2s);
    EXPECT_EQ(error_callbacks, 0);
  }

  /**
   * @brief A stopped server scope prevents an outstanding handshake from dispatching an error.
   */
  TEST_F(HttpsHandlerLifetimeTest, StoppedScopeSkipsHandshakeCallback) {
    server->on_error = [this](auto, const auto &) {
      ++error_callbacks;
    };
    boost::asio::io_context client_io;
    tcp::socket client {client_io};
    client.connect({boost::asio::ip::address_v4::loopback(), port});
    server->io_service->poll();
    handler_scope->stop();
    client.close();
    server->io_service->run_for(2s);
    EXPECT_EQ(error_callbacks, 0);
  }
}  // namespace

TEST(HttpsClientIdentity, RequestsUseTheirOwnCertificateAfterAnotherClientHandshakes) {
  const auto host = crypto::gen_creds("USB host", 2048);
  const auto first = crypto::gen_creds("USB first", 2048);
  const auto second = crypto::gen_creds("USB second", 2048);
  const auto certificate = std::filesystem::path(SUNSHINE_TEST_BIN_DIR) / "usb_host.pem";
  const auto key = std::filesystem::path(SUNSHINE_TEST_BIN_DIR) / "usb_host_key.pem";
  std::ofstream(certificate) << host.x509;
  std::ofstream(key) << host.pkey;
  std::shared_ptr<SimpleWeb::ScopeRunner> scope;
  auto server = nvhttp::test_support::make_https_server(certificate.string(), key.string(), scope, true);
  server->resource["^/certificate$"]["GET"] = [](auto response, auto request) {
    const nlohmann::json body = {{"certificate", nvhttp::client_certificate(*request)}};
    response->write(body.dump());
  };
  server->io_service = std::make_shared<boost::asio::io_context>();
  server->config.address = "127.0.0.1";
  server->config.port = 0;
  unsigned short port = 0;
  server->start([&](unsigned short assigned) {
    port = assigned;
  });
  server->io_service->poll();
  server->io_service->restart();
  std::jthread serving([&] {
    server->io_service->run();
  });
  auto cleanup = util::fail_guard([&] {
    server->stop();
    serving.join();
    std::filesystem::remove(certificate);
    std::filesystem::remove(key);
  });
  boost::asio::io_context io;
  auto context = [](const crypto::creds_t &credentials) {
    auto value = std::make_unique<boost::asio::ssl::context>(boost::asio::ssl::context::tls_client);
    value->set_verify_mode(boost::asio::ssl::verify_none);
    value->use_certificate_chain(boost::asio::buffer(credentials.x509));
    value->use_private_key(boost::asio::buffer(credentials.pkey), boost::asio::ssl::context::pem);
    return value;
  };
  auto first_context = context(first);
  auto second_context = context(second);
  boost::asio::ssl::stream<tcp::socket> a(io, *first_context), b(io, *second_context);
  for (auto *socket : {&a, &b}) {
    socket->lowest_layer().connect({boost::asio::ip::address_v4::loopback(), port});
    socket->handshake(boost::asio::ssl::stream_base::client);
  }
  auto request = [](auto &socket) {
    const std::string get = "GET /certificate HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    boost::asio::write(socket, boost::asio::buffer(get));
    boost::asio::streambuf response;
    boost::system::error_code error;
    boost::asio::read(socket, response, error);
    socket.shutdown(error);
    const std::string wire(boost::asio::buffers_begin(response.data()), boost::asio::buffers_end(response.data()));
    const auto body = wire.substr(wire.find("\r\n\r\n") + 4);
    EXPECT_NE(wire.find("Content-Length: " + std::to_string(body.size()) + "\r\n"), std::string::npos);
    return nlohmann::json::parse(body).at("certificate").get<std::string>();
  };
  const auto a_response = request(a);
  const auto b_response = request(b);
  EXPECT_NE(a_response.find(first.x509), std::string::npos);
  EXPECT_EQ(a_response.find(second.x509), std::string::npos);
  EXPECT_NE(b_response.find(second.x509), std::string::npos);
}

namespace {
  /**
   * @brief Send USB requests over TLS connections established before pairing changes.
   */
  struct UsbHttpsAuthorizationTest: BaseTest {
    /**
     * @brief Pair two clients and establish a TLS connection.
     */
    void SetUp() override {
      BaseTest::SetUp();
      directory = std::filesystem::path(SUNSHINE_TEST_BIN_DIR);
      original_state = config::nvhttp.file_state;
      config::nvhttp.file_state = (directory / "usb_authorization.json").string();
      nvhttp::test_support::reset_client_state();
      const auto host = crypto::gen_creds("USB authorization host", 2048);
      client = crypto::gen_creds("USB authorization client", 2048);
      const auto other = crypto::gen_creds("Other paired client", 2048);
      client_id = nvhttp::test_support::add_client("client", client.x509, true);
      nvhttp::test_support::add_client("other", other.x509, true);
      std::ofstream(directory / "usb_authorization.pem") << host.x509;
      std::ofstream(directory / "usb_authorization_key.pem") << host.pkey;
      server = nvhttp::test_support::make_https_server(
        (directory / "usb_authorization.pem").string(),
        (directory / "usb_authorization_key.pem").string(),
        scope,
        true
      );
      knightbus::configure_http(*server, [&](const auto &certificate, const auto &address, auto, auto reply) {
        ++dispatched;
        reply(200, {{"certificate", certificate}, {"address", address}});
      });
      server->io_service = std::make_shared<boost::asio::io_context>();
      server->config.address = "127.0.0.1";
      server->config.port = 0;
      server->start([&](unsigned short assigned) {
        port = assigned;
      });
      server->io_service->poll();
      server->io_service->restart();
      serving = std::jthread([&] {
        server->io_service->run();
      });
      context.set_verify_mode(boost::asio::ssl::verify_none);
      context.use_certificate_chain(boost::asio::buffer(client.x509));
      context.use_private_key(boost::asio::buffer(client.pkey), boost::asio::ssl::context::pem);
      socket = std::make_unique<boost::asio::ssl::stream<tcp::socket>>(io, context);
      socket->lowest_layer().connect({boost::asio::ip::address_v4::loopback(), port});
      socket->handshake(boost::asio::ssl::stream_base::client);
    }

    /**
     * @brief Drain HTTP callbacks and restore pairing state.
     */
    void TearDown() override {
      socket.reset();
      if (server) {
        server->stop();
      }
      if (serving.joinable()) {
        serving.join();
      }
      server.reset();
      nvhttp::test_support::reset_client_state();
      for (const auto &file : {"usb_authorization.json", "usb_authorization.pem", "usb_authorization_key.pem"}) {
        std::filesystem::remove(directory / file);
      }
      config::nvhttp.file_state = original_state;
      BaseTest::TearDown();
    }

    /**
     * @brief Dispatch a request through the production USB handler.
     * @param body Serialized request.
     * @return HTTP response including status and headers.
     */
    std::string request(const std::string &body = "{}") {
      const auto post = "POST /knightbus/session HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
      boost::asio::write(*socket, boost::asio::buffer(post));
      boost::asio::streambuf response;
      boost::system::error_code error;
      boost::asio::read(*socket, response, error);
      return {boost::asio::buffers_begin(response.data()), boost::asio::buffers_end(response.data())};
    }

    std::filesystem::path directory;  ///< Fixture output directory.
    std::string original_state;  ///< Restored state file setting.
    std::string client_id;  ///< Paired record modified after handshake.
    crypto::creds_t client;  ///< Client TLS identity.
    std::atomic_int dispatched = 0;  ///< Requests reaching importer setup.
    unsigned short port = 0;  ///< Loopback listener port.
    std::shared_ptr<SimpleWeb::ScopeRunner> scope;  ///< Server callback lifetime.
    std::unique_ptr<SimpleWeb::ServerBase<nvhttp::SunshineHTTPS>> server;  ///< Production HTTPS handler.
    std::jthread serving;  ///< HTTPS executor.
    boost::asio::io_context io;  ///< Client executor.
    boost::asio::ssl::context context {boost::asio::ssl::context::tls_client};  ///< Client TLS state.
    std::unique_ptr<boost::asio::ssl::stream<tcp::socket>> socket;  ///< Connection retained across unpairing.
  };
}  // namespace

TEST_F(UsbHttpsAuthorizationTest, PairedRequestPreservesIdentityAndFramesJson) {
  const auto response = request();
  EXPECT_TRUE(response.starts_with("HTTP/1.1 200"));
  const auto body = response.substr(response.find("\r\n\r\n") + 4);
  EXPECT_NE(response.find("Content-Length: " + std::to_string(body.size()) + "\r\n"), std::string::npos);
  EXPECT_EQ(nlohmann::json::parse(body).at("certificate"), client.x509);
  EXPECT_EQ(nlohmann::json::parse(body).at("address"), "127.0.0.1");
  EXPECT_EQ(dispatched, 1);
}

TEST_F(UsbHttpsAuthorizationTest, UnpairingRejectsRequestsOnAnExistingTlsConnection) {
  ASSERT_TRUE(nvhttp::unpair_client(client_id));
  ASSERT_FALSE(nvhttp::get_all_clients().empty());
  EXPECT_TRUE(request().starts_with("HTTP/1.1 403"));
  EXPECT_EQ(dispatched, 0);
}

TEST_F(UsbHttpsAuthorizationTest, DisablingRejectsRequestsOnAnExistingTlsConnection) {
  ASSERT_TRUE(nvhttp::set_client_enabled(client_id, false));
  EXPECT_TRUE(request().starts_with("HTTP/1.1 403"));
  EXPECT_EQ(dispatched, 0);
}

TEST_F(UsbHttpsAuthorizationTest, DuplicatePairedIdentitiesFailClosed) {
  ASSERT_TRUE(nvhttp::test_support::duplicate_client(client_id));
  EXPECT_TRUE(request().starts_with("HTTP/1.1 403"));
  EXPECT_EQ(dispatched, 0);
}

TEST_F(UsbHttpsAuthorizationTest, InvalidJsonNeverReachesImporter) {
  EXPECT_TRUE(request("invalid").starts_with("HTTP/1.1 400"));
  EXPECT_EQ(dispatched, 0);
}

TEST_F(UsbHttpsAuthorizationTest, OversizedBodyNeverReachesImporter) {
  EXPECT_TRUE(request(std::string(nvhttp::MAX_HTTPS_REQUEST_BYTES + 1, ' ')).starts_with("HTTP/1.1 413"));
  EXPECT_EQ(dispatched, 0);
}
