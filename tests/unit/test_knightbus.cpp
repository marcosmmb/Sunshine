/**
 * @file tests/unit/test_knightbus.cpp
 * @brief KnightBus identity, policy and lifecycle regressions.
 */
// test includes
#include "../tests_common.h"

// standard includes
#include <future>
#include <stdexcept>
#include <vector>

// local includes
#include "src/config.h"
#include "src/crypto.h"
#include "src/knightbus.h"
#include "src/nvhttp.h"

using knightbus::json;

namespace {
  /**
   * @brief Allow synthetic identities in lifecycle tests.
   * @return Always true.
   */
  bool allow_client(const std::string &) {
    return true;
  }

  /**
   * @brief Return a valid public identity using Sunshine's certificate helper.
   */
  json identity() {
    auto [certificate, key] = crypto::gen_creds("KnightBus test", 2048);
    auto cert = crypto::x509(certificate);
    const int length = i2d_X509(cert.get(), nullptr);
    std::string der(length, '\0');
    auto *bytes = reinterpret_cast<unsigned char *>(der.data());
    i2d_X509(cert.get(), &bytes);
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char *>(der.data()), der.size(), digest);
    auto hex = [](const unsigned char *data, std::size_t size) {
      constexpr char digits[] = "0123456789abcdef";
      std::string out;
      for (std::size_t i = 0; i < size; ++i) {
        out += digits[data[i] >> 4];
        out += digits[data[i] & 15];
      }
      return out;
    };
    return {{"certificate", hex(reinterpret_cast<const unsigned char *>(der.data()), der.size())}, {"fingerprint", hex(digest, sizeof(digest))}};
  }

  /**
   * @brief Create a client identity exchange.
   */
  json exchange() {
    return {{"version", 1}, {"nonce", std::string(64, 'a')}, {"exporter", identity()}, {"usb_port", 3337}, {"control_port", 3338}};
  }

  /**
   * @brief Record SDK management without USB hardware.
   */
  class control: public knightbus::control_t {
  public:
    json status = identity();  ///< SDK-validated local public identity.
    std::vector<json> calls;  ///< Ordered activity requests.
    std::function<void(const std::string &)> hook;  ///< Optional synchronization point.
    std::string fail;  ///< Operation that fails after dispatch.
    bool saw_cancellation = false;  ///< Cancellation reaches the activity facade.

    json call(const json &request, const std::function<bool()> &cancelled = {}) override {
      calls.push_back(request);
      const auto operation = request.at("operation").get<std::string>();
      if (hook) {
        hook(operation);
      }
      if (cancelled && cancelled()) {
        saw_cancellation = true;
        throw std::runtime_error("cancelled activity");
      }
      if (operation == fail) {
        throw std::runtime_error("activity failed");
      }
      return {{"active", operation != "stop"}, {"identity", status}, {"sessions", json::array()}};
    }
  };
}  // namespace

TEST(KnightBus, ImportRequiresBothSdkSupportAndUserConsent) {
  const bool original = config::usb.enabled;
  config::usb.enabled = false;
  EXPECT_FALSE(knightbus::enabled());
  config::usb.enabled = true;
#ifdef SUNSHINE_KNIGHTBUS
  EXPECT_TRUE(knightbus::enabled());
#else
  EXPECT_FALSE(knightbus::enabled());
#endif
  config::usb.enabled = original;
}

TEST(KnightBus, ValidatesBoundedIdentityEnvelopeAndExactExchange) {
  auto request = exchange();
  ASSERT_TRUE(knightbus::valid_request(request));
  for (const auto &field : {"version", "nonce", "exporter", "usb_port", "control_port"}) {
    auto bad = request;
    bad.erase(field);
    EXPECT_FALSE(knightbus::valid_request(bad));
  }
  for (auto nonce : {"", "aa", "AA", "zz"}) {
    auto bad = request;
    bad["nonce"] = nonce;
    EXPECT_FALSE(knightbus::valid_request(bad));
  }
  request["exporter"]["fingerprint"] = "not-hex";
  EXPECT_FALSE(knightbus::valid_request(request));
  request = exchange();
  request["usb_port"] = 80;
  EXPECT_FALSE(knightbus::valid_request(request));
  request = exchange();
  request["address"] = "another-host";
  EXPECT_FALSE(knightbus::valid_request(request));
}

TEST(KnightBus, ExchangeBindsPeerAddressAndReturnsNonce) {
  control sdk;
  knightbus::importer_t importer(sdk);
  const auto request = exchange();
  const auto response = importer.begin(request, "2001:db8::1");
  EXPECT_EQ(response.at("nonce"), request.at("nonce"));
  EXPECT_EQ(response.at("importer"), sdk.status);
  ASSERT_EQ(sdk.calls.size(), 1);
  EXPECT_EQ(sdk.calls.back().at("usb"), "[2001:db8::1]:3337");
  EXPECT_EQ(sdk.calls.back().at("control"), "[2001:db8::1]:3338");
  EXPECT_EQ(sdk.calls.back().at("peer"), request.at("exporter"));
  EXPECT_THROW(importer.begin(request, "127.0.0.1"), std::invalid_argument);
  importer.poll();
  EXPECT_EQ(sdk.calls.back().at("operation"), "poll");
  importer.stop();
  EXPECT_EQ(sdk.calls.back().at("operation"), "stop");
  const auto count = sdk.calls.size();
  importer.stop();
  importer.poll();
  EXPECT_EQ(sdk.calls.size(), count);
}

TEST(KnightBus, SdkFailureStillAllowsExplicitActivityCleanup) {
  control sdk;
  sdk.fail = "begin_import";
  knightbus::importer_t importer(sdk);
  EXPECT_THROW(importer.begin(exchange(), "127.0.0.1"), std::runtime_error);
  importer.stop();
  EXPECT_EQ(sdk.calls.back().at("operation"), "stop");
}

TEST(KnightBus, RejectsMalformedSetupBeforeSdkCalls) {
  control sdk;
  knightbus::importer_t importer(sdk);
  auto request = exchange();
  request["version"] = 2;
  EXPECT_THROW(importer.begin(request, "127.0.0.1"), std::invalid_argument);
  EXPECT_THROW(importer.begin(exchange(), "0.0.0.0"), std::invalid_argument);
  EXPECT_THROW(importer.begin(exchange(), "224.0.0.1"), std::invalid_argument);
  EXPECT_TRUE(sdk.calls.empty());
}

TEST(KnightBus, CancellationIsPassedToSdkAndDoesNotBlockCleanup) {
  control sdk;
  bool cancelled = false;
  knightbus::importer_t importer(sdk, [&] {
    return cancelled;
  });
  importer.begin(exchange(), "127.0.0.1");
  cancelled = true;
  EXPECT_THROW(importer.poll(), std::runtime_error);
  EXPECT_TRUE(sdk.saw_cancellation);
  importer.stop();
  EXPECT_EQ(sdk.calls.back().at("operation"), "stop");
}

namespace {
  /**
   * @brief Keep observable fake control state outside the worker handle.
   */
  class borrowed_control: public knightbus::control_t {
  public:
    control &sdk;  ///< Test-owned control.

    explicit borrowed_control(control &sdk):
        sdk(sdk) {}

    json call(const json &request, const std::function<bool()> &cancelled = {}) override {
      return sdk.call(request, cancelled);
    }
  };
}  // namespace

TEST(KnightBus, WorkerRequiresUniqueMatchingStreamAndNeverLoadsSdkForRejections) {
  int opened = 0;
  knightbus::manager_t manager([&]() -> std::unique_ptr<knightbus::control_t> {
    ++opened;
    return nullptr;
  },
                               allow_client);
  const auto request = exchange();
  auto check = [&](const std::string &cert, const std::string &address, json body, int expected) {
    int code = 0;
    manager.setup(cert, address, std::move(body), [&](int status, json) {
      code = status;
    });
    EXPECT_EQ(code, expected);
  };
  check("paired", "127.0.0.1", request, 409);
  manager.stream_started(1, "", "127.0.0.1");
  check("", "127.0.0.1", request, 409);
  manager.stream_started(1, "paired", "127.0.0.1");
  check("unknown", "127.0.0.1", request, 409);
  check("paired", "127.0.0.2", request, 409);
  check("paired", "127.0.0.1", json::object(), 400);
  manager.stream_started(2, "paired", "127.0.0.1");
  check("paired", "127.0.0.1", request, 409);
  manager.stream_stopped(1);
  manager.stream_stopped(2);
  manager.stream_stopped(3);
  check("paired", "127.0.0.1", request, 409);
  EXPECT_EQ(opened, 0);
}

TEST(KnightBus, WorkerReleasesOnStreamStopAndRejectsCompetingPair) {
  control sdk;
  std::promise<void> polled;
  sdk.hook = [&](const std::string &operation) {
    if (operation == "poll") {
      polled.set_value();
    }
  };
  knightbus::manager_t manager([&] {
    return std::make_unique<borrowed_control>(sdk);
  },
                               allow_client);
  manager.stream_started(1, "paired", "127.0.0.1");
  manager.stream_started(2, "other", "127.0.0.2");
  std::promise<int> response;
  auto response_owner = std::make_shared<int>(0);
  std::weak_ptr<int> response_lifetime = response_owner;
  manager.setup("paired", "127.0.0.1", exchange(), [&, response_owner = std::move(response_owner)](int code, json) {
    response.set_value(code);
  });
  auto ready = response.get_future();
  ASSERT_EQ(ready.wait_for(std::chrono::seconds(3)), std::future_status::ready);
  EXPECT_EQ(ready.get(), 200);
  EXPECT_EQ(polled.get_future().wait_for(std::chrono::seconds(3)), std::future_status::ready);
  EXPECT_TRUE(response_lifetime.expired());
  int rejected = 0;
  manager.setup("other", "127.0.0.2", exchange(), [&](int code, json) {
    rejected = code;
  });
  EXPECT_EQ(rejected, 409);
  manager.stream_stopped(1);
  manager.shutdown();
  EXPECT_EQ(sdk.calls.back().at("operation"), "stop");
}

TEST(KnightBus, StopDuringSetupCannotPublishIntoReplacementStream) {
  control sdk;
  std::promise<void> leased;
  std::promise<void> proceed;
  auto continuation = proceed.get_future();
  sdk.hook = [&](const std::string &operation) {
    if (operation == "begin_import") {
      leased.set_value();
      continuation.wait_for(std::chrono::seconds(3));
    }
  };
  knightbus::manager_t manager([&] {
    return std::make_unique<borrowed_control>(sdk);
  },
                               allow_client);
  manager.stream_started(1, "paired", "127.0.0.1");
  std::promise<int> response;
  manager.setup("paired", "127.0.0.1", exchange(), [&](int code, json) {
    response.set_value(code);
  });
  EXPECT_EQ(leased.get_future().wait_for(std::chrono::seconds(3)), std::future_status::ready);
  manager.stream_started(1, "paired", "127.0.0.1");
  proceed.set_value();
  auto ready = response.get_future();
  ASSERT_EQ(ready.wait_for(std::chrono::seconds(3)), std::future_status::ready);
  EXPECT_EQ(ready.get(), 503);
  manager.shutdown();
  EXPECT_EQ(sdk.calls.back().at("operation"), "stop");
}

TEST(KnightBus, MissingSdkFailsOnlyUsbAndShutdownRejectsFurtherSetup) {
  knightbus::manager_t manager([]() -> std::unique_ptr<knightbus::control_t> {
    return nullptr;
  },
                               allow_client);
  manager.stream_started(1, "paired", "127.0.0.1");
  std::promise<int> response;
  manager.setup("paired", "127.0.0.1", exchange(), [&](int code, json) {
    response.set_value(code);
  });
  auto ready = response.get_future();
  ASSERT_EQ(ready.wait_for(std::chrono::seconds(3)), std::future_status::ready);
  EXPECT_EQ(ready.get(), 503);
  manager.shutdown();
  int rejected = 0;
  manager.setup("paired", "127.0.0.1", exchange(), [&](int code, json) {
    rejected = code;
  });
  EXPECT_EQ(rejected, 409);
}

TEST(KnightBus, MatchesMappedIpv4AddressesInEitherDirection) {
  for (const bool mapped_stream : {false, true}) {
    control sdk;
    knightbus::manager_t manager([&] {
      return std::make_unique<borrowed_control>(sdk);
    },
                                 allow_client);
    manager.stream_started(1, "paired", mapped_stream ? "::ffff:192.0.2.1" : "192.0.2.1");
    std::promise<int> response;
    manager.setup("paired", mapped_stream ? "192.0.2.1" : "::ffff:192.0.2.1", exchange(), [&](int code, json) {
      response.set_value(code);
    });
    auto ready = response.get_future();
    ASSERT_EQ(ready.wait_for(std::chrono::seconds(3)), std::future_status::ready);
    EXPECT_EQ(ready.get(), 200);
    manager.shutdown();
    EXPECT_EQ(sdk.calls[0].at("usb"), "192.0.2.1:3337");
  }
}

TEST(KnightBus, ShutdownJoinsPendingSetupAndDestroysItsResponseBeforeReturning) {
  control sdk;
  std::promise<void> entered;
  std::promise<void> proceed;
  auto continuation = proceed.get_future();
  sdk.hook = [&](const std::string &operation) {
    if (operation == "begin_import") {
      entered.set_value();
      continuation.wait();
    }
  };
  knightbus::manager_t manager([&] {
    return std::make_unique<borrowed_control>(sdk);
  },
                               allow_client);
  manager.stream_started(1, "paired", "127.0.0.1");
  auto owner = std::make_shared<int>(0);
  std::weak_ptr<int> lifetime = owner;
  int status = 0;
  manager.setup("paired", "127.0.0.1", exchange(), [&, owner = std::move(owner)](int code, json) {
    status = code;
  });
  auto unblock = util::fail_guard([&] {
    proceed.set_value();
  });
  ASSERT_EQ(entered.get_future().wait_for(std::chrono::seconds(3)), std::future_status::ready);
  auto stopped = std::async(std::launch::async, [&] {
    manager.shutdown();
  });
  EXPECT_EQ(stopped.wait_for(std::chrono::milliseconds(50)), std::future_status::timeout);
  EXPECT_FALSE(lifetime.expired());
  proceed.set_value();
  unblock.disable();
  EXPECT_EQ(stopped.wait_for(std::chrono::seconds(3)), std::future_status::ready);
  EXPECT_EQ(status, 503);
  EXPECT_TRUE(lifetime.expired());
  EXPECT_EQ(sdk.calls.back().at("operation"), "stop");
}

namespace {
  /**
   * @brief Exercise importer cancellation against real paired-client state.
   */
  class UsbRevocationTest: public BaseTest, public testing::WithParamInterface<int> {
  protected:
    /**
     * @brief Isolate persistent state and pair an owner and an unrelated client.
     */
    void SetUp() override {
      BaseTest::SetUp();
      original_state = config::nvhttp.file_state;
      config::nvhttp.file_state = (std::filesystem::path(SUNSHINE_TEST_BIN_DIR) / "usb_revocation.json").string();
      nvhttp::test_support::reset_client_state();
      certificate = crypto::gen_creds("USB owner", 2048).x509;
      client = nvhttp::test_support::add_client("owner", certificate, true);
      other = crypto::gen_creds("Other client", 2048).x509;
      nvhttp::test_support::add_client("other", other, true);
    }

    /**
     * @brief Remove test state and restore the state-file setting.
     */
    void TearDown() override {
      nvhttp::test_support::reset_client_state();
      std::filesystem::remove(config::nvhttp.file_state);
      config::nvhttp.file_state = original_state;
      BaseTest::TearDown();
    }

    /**
     * @brief Remove the owner's unique enabled pairing through production operations.
     */
    void revoke() {
      switch (GetParam()) {
        case 0:
          EXPECT_TRUE(nvhttp::unpair_client(client));
          break;
        case 1:
          EXPECT_TRUE(nvhttp::set_client_enabled(client, false));
          break;
        case 2:
          nvhttp::erase_all_clients();
          break;
        case 3:
          EXPECT_TRUE(nvhttp::test_support::duplicate_client(client));
          break;
      }
      EXPECT_FALSE(nvhttp::is_client_authorized(certificate));
      EXPECT_EQ(nvhttp::is_client_authorized(other), GetParam() != 2);
    }

    std::string original_state;  ///< Restored state-file setting.
    std::string certificate;  ///< Stream owner's TLS identity.
    std::string other;  ///< Unrelated paired identity.
    std::string client;  ///< Owner's pairing record.
  };
}  // namespace

TEST_P(UsbRevocationTest, RevokedOwnerCannotBeginQueuedSetup) {
  int opened = 0;
  knightbus::manager_t manager([&]() -> std::unique_ptr<knightbus::control_t> {
    ++opened;
    return nullptr;
  },
                               nvhttp::is_client_authorized);
  manager.stream_started(1, certificate, "127.0.0.1");
  revoke();
  std::promise<int> response;
  manager.setup(certificate, "127.0.0.1", exchange(), [&](int code, json) {
    response.set_value(code);
  });
  auto ready = response.get_future();
  ASSERT_EQ(ready.wait_for(std::chrono::seconds(3)), std::future_status::ready);
  EXPECT_EQ(ready.get(), 503);
  manager.shutdown();
  EXPECT_EQ(opened, 0);
}

TEST_P(UsbRevocationTest, RevocationDuringSetupCannotPublishSuccess) {
  control sdk;
  knightbus::manager_t manager([&] {
    return std::make_unique<borrowed_control>(sdk);
  },
                               [&](const std::string &owner) {
                                 const bool authorized = nvhttp::is_client_authorized(owner);
                                 // Simulate revocation immediately after the SDK's final cancellation check.
                                 if (sdk.calls.size() == 1 && authorized) {
                                   revoke();
                                 }
                                 return authorized;
                               });
  manager.stream_started(1, certificate, "127.0.0.1");
  std::promise<int> response;
  manager.setup(certificate, "127.0.0.1", exchange(), [&](int code, json) {
    response.set_value(code);
  });
  auto ready = response.get_future();
  ASSERT_EQ(ready.wait_for(std::chrono::seconds(3)), std::future_status::ready);
  EXPECT_EQ(ready.get(), 503);
  manager.shutdown();
  ASSERT_EQ(sdk.calls.size(), 2);
  EXPECT_EQ(sdk.calls.back().at("operation"), "stop");
}

TEST_P(UsbRevocationTest, RevocationReleasesActiveImportWithoutStoppingStream) {
  control sdk;
  std::promise<void> polled;
  std::promise<void> released;
  sdk.hook = [&](const std::string &operation) {
    if (operation == "stop") {
      released.set_value();
    }
  };
  knightbus::manager_t manager([&] {
    return std::make_unique<borrowed_control>(sdk);
  },
                               [&](const std::string &owner) {
                                 const bool authorized = nvhttp::is_client_authorized(owner);
                                 if (sdk.calls.size() == 2 && authorized) {
                                   polled.set_value();
                                 }
                                 return authorized;
                               });
  manager.stream_started(1, certificate, "127.0.0.1");
  std::promise<int> response;
  manager.setup(certificate, "127.0.0.1", exchange(), [&](int code, json) {
    response.set_value(code);
  });
  auto ready = response.get_future();
  ASSERT_EQ(ready.wait_for(std::chrono::seconds(3)), std::future_status::ready);
  EXPECT_EQ(ready.get(), 200);
  ASSERT_EQ(polled.get_future().wait_for(std::chrono::seconds(3)), std::future_status::ready);
  revoke();
  EXPECT_EQ(released.get_future().wait_for(std::chrono::seconds(3)), std::future_status::ready);
  manager.shutdown();
  ASSERT_EQ(sdk.calls.size(), 3);
  EXPECT_EQ(sdk.calls.back().at("operation"), "stop");
}

TEST_P(UsbRevocationTest, RevocationCancelsAnInFlightSdkOperation) {
  control sdk;
  std::promise<void> released;
  sdk.hook = [&](const std::string &operation) {
    if (operation == "poll") {
      revoke();
    } else if (operation == "stop") {
      released.set_value();
    }
  };
  knightbus::manager_t manager([&] {
    return std::make_unique<borrowed_control>(sdk);
  },
                               nvhttp::is_client_authorized);
  manager.stream_started(1, certificate, "127.0.0.1");
  manager.setup(certificate, "127.0.0.1", exchange(), [](int code, json) {
    EXPECT_EQ(code, 200);
  });
  EXPECT_EQ(released.get_future().wait_for(std::chrono::seconds(3)), std::future_status::ready);
  manager.shutdown();
  EXPECT_TRUE(sdk.saw_cancellation);
  ASSERT_EQ(sdk.calls.size(), 3);
  EXPECT_EQ(sdk.calls.back().at("operation"), "stop");
}

INSTANTIATE_TEST_SUITE_P(PairingChanges, UsbRevocationTest, testing::Values(0, 1, 2, 3));
