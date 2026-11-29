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
#include "src/crypto.h"
#include "src/knightbus.h"

using knightbus::json;

namespace {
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
   * @brief Match Moonlight's paired exchange exactly.
   */
  json exchange() {
    return {{"version", 1}, {"nonce", std::string(64, 'a')}, {"exporter", identity()}, {"usb_port", 3337}, {"control_port", 3338}};
  }

  /**
   * @brief Record SDK management without USB hardware.
   */
  class control: public knightbus::control_t {
  public:
    json status = identity();  ///< Local public host identity.
    json devices = json::array();  ///< Exporter-filtered inventory.
    std::vector<json> calls;  ///< Ordered requests.
    std::function<void(const std::string &)> hook;  ///< Optional synchronization point.
    std::string fail;  ///< Operation that fails after dispatch.
    std::string state = "active";  ///< Native attachment lifecycle.

    control() {
      status["importer"] = true;
      status["role"] = "idle";
    }

    json call(const json &request) override {
      calls.push_back(request);
      const auto &value = request.at("value");
      const std::string operation = request.at("kind") == "host" ? value.at("operation").get<std::string>() : value.at(0).get<std::string>();
      if (hook) {
        hook(operation);
      }
      if (operation == fail) {
        throw std::runtime_error("ambiguous mutation");
      }
      if (operation == "status" && request.at("kind") == "host") {
        return {{"host", {{"kind", "status"}, {"value", status}}}};
      }
      if (operation == "list") {
        return {{"devices", devices}};
      }
      if (operation == "attach" || operation == "status") {
        return {{"session", {{"id", {{"epoch", "1"}, {"serial", "2"}}}, {"state", state}, {"error", nullptr}}}};
      }
      return {{"done", true}};
    }
  };
}  // namespace

TEST(KnightBus, ValidatesIdentityAndExactExchange) {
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
  request["exporter"]["fingerprint"] = std::string(64, '0');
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
  knightbus::importer_t importer(sdk, "987");
  const auto request = exchange();
  const auto response = importer.begin(request, "2001:db8::1");
  EXPECT_EQ(response.at("nonce"), request.at("nonce"));
  EXPECT_EQ(response.at("importer").at("fingerprint"), sdk.status.at("fingerprint"));
  ASSERT_EQ(sdk.calls.size(), 3);
  EXPECT_EQ(sdk.calls.back().at("value").at("usb"), "[2001:db8::1]:3337");
  EXPECT_EQ(sdk.calls.back().at("value").at("token"), "987");
  EXPECT_THROW(importer.begin(request, "127.0.0.1"), std::invalid_argument);
  importer.stop();
  EXPECT_EQ(sdk.calls.back().at("value").at("operation"), "release_import");
  const auto count = sdk.calls.size();
  importer.stop();
  importer.poll();
  EXPECT_EQ(sdk.calls.size(), count);
}

TEST(KnightBus, NeverAdoptsStandaloneRuntime) {
  control sdk;
  sdk.status["role"] = "importer";
  knightbus::importer_t importer(sdk, "1");
  EXPECT_THROW(importer.begin(exchange(), "127.0.0.1"), std::runtime_error);
  importer.stop();
  EXPECT_EQ(sdk.calls.size(), 1);
}

TEST(KnightBus, ReleasesAmbiguousLeaseWithOriginalToken) {
  control sdk;
  sdk.fail = "lease_import";
  knightbus::importer_t importer(sdk, "123");
  EXPECT_THROW(importer.begin(exchange(), "127.0.0.1"), std::runtime_error);
  importer.stop();
  EXPECT_EQ(sdk.calls.back().at("value").at("operation"), "release_import");
  EXPECT_EQ(sdk.calls.back().at("value").at("token"), "123");
}

TEST(KnightBus, ImportsOnlyApprovedNonbusyDevicesAndDoesNotReplay) {
  control sdk;
  knightbus::importer_t importer(sdk, "1");
  importer.begin(exchange(), "127.0.0.1");
  sdk.devices = {{{"key", {{"id", "1"}, {"generation", "2"}}}, {"busy", true}}};
  importer.poll();
  EXPECT_EQ(sdk.calls.back().at("value").at(0), "list");
  sdk.devices[0]["busy"] = false;
  importer.poll();
  importer.poll();
  EXPECT_EQ(std::count_if(sdk.calls.begin(), sdk.calls.end(), [](const json &request) {
              return request.at("kind") == "control" && request.at("value").at(0) == "attach";
            }),
            1);
  sdk.state = "quarantined";
  sdk.fail = "list";
  EXPECT_THROW(importer.poll(), std::runtime_error);
  EXPECT_EQ(sdk.calls.back().at("value").at(0), "status");
  importer.stop();
}

TEST(KnightBus, RejectsMalformedSetupBeforeSdkCalls) {
  control sdk;
  knightbus::importer_t importer(sdk, "1");
  auto request = exchange();
  request["version"] = 2;
  EXPECT_THROW(importer.begin(request, "127.0.0.1"), std::invalid_argument);
  EXPECT_TRUE(sdk.calls.empty());
  EXPECT_THROW(importer.begin(exchange(), "0.0.0.0"), std::invalid_argument);
  EXPECT_TRUE(sdk.calls.empty());
  sdk.status["importer"] = false;
  EXPECT_THROW(importer.begin(exchange(), "127.0.0.1"), std::runtime_error);
  importer.stop();
  EXPECT_EQ(sdk.calls.size(), 1);
}

TEST(KnightBus, DoesNotReplayAttachAfterDiscoveryGenerationChanges) {
  control sdk;
  knightbus::importer_t importer(sdk, "1");
  importer.begin(exchange(), "127.0.0.1");
  sdk.devices = {{{"key", {{"id", "1"}, {"generation", "1"}}}, {"busy", false}}};
  sdk.fail = "attach";
  EXPECT_THROW(importer.poll(), std::runtime_error);
  sdk.fail.clear();
  sdk.devices[0]["key"]["generation"] = "2";
  importer.poll();
  EXPECT_EQ(std::count_if(sdk.calls.begin(), sdk.calls.end(), [](const json &request) {
              return request.at("kind") == "control" && request.at("value").at(0) == "attach";
            }),
            1);
  importer.stop();
}

TEST(KnightBus, BoundsDeviceAdmission) {
  control sdk;
  knightbus::importer_t importer(sdk, "1");
  importer.begin(exchange(), "127.0.0.1");
  for (int id = 1; id <= 9; ++id) {
    sdk.devices.push_back({{"key", {{"id", std::to_string(id)}, {"generation", "1"}}}, {"busy", false}});
  }
  importer.poll();
  EXPECT_EQ(std::count_if(sdk.calls.begin(), sdk.calls.end(), [](const json &request) {
              return request.at("kind") == "control" && request.at("value").at(0) == "attach";
            }),
            8);
  importer.stop();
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

    json call(const json &request) override {
      return sdk.call(request);
    }
  };
}  // namespace

TEST(KnightBus, WorkerRequiresUniqueMatchingStreamAndNeverLoadsSdkForRejections) {
  int opened = 0;
  knightbus::manager_t manager([&]() -> std::unique_ptr<knightbus::control_t> {
    ++opened;
    return nullptr;
  });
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
    if (operation == "list") {
      polled.set_value();
    }
  };
  knightbus::manager_t manager([&] {
    return std::make_unique<borrowed_control>(sdk);
  });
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
  EXPECT_EQ(sdk.calls.back().at("value").at("operation"), "release_import");
}

TEST(KnightBus, StopDuringSetupCannotPublishIntoReplacementStream) {
  control sdk;
  std::promise<void> leased;
  std::promise<void> proceed;
  auto continuation = proceed.get_future();
  sdk.hook = [&](const std::string &operation) {
    if (operation == "lease_import") {
      leased.set_value();
      continuation.wait_for(std::chrono::seconds(3));
    }
  };
  knightbus::manager_t manager([&] {
    return std::make_unique<borrowed_control>(sdk);
  });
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
  EXPECT_EQ(sdk.calls.back().at("value").at("operation"), "release_import");
}

TEST(KnightBus, MissingSdkFailsOnlyUsbAndShutdownRejectsFurtherSetup) {
  knightbus::manager_t manager([]() -> std::unique_ptr<knightbus::control_t> {
    return nullptr;
  });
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

TEST(KnightBus, RenewsThroughoutSlowAttachmentAndStatusBatches) {
  using namespace std::chrono_literals;
  control sdk;
  auto clock = std::chrono::steady_clock::time_point {};
  auto expires = clock;
  int renewals = 0;
  sdk.hook = [&](const std::string &operation) {
    if (operation == "lease_import" || operation == "renew_import") {
      if (operation == "renew_import") {
        EXPECT_LT(clock + 2s, expires);
        ++renewals;
      }
      expires = clock + 15s;
    } else if (operation == "attach" || operation == "list" || operation == "status") {
      if (expires != std::chrono::steady_clock::time_point {}) {
        EXPECT_LT(clock + 2s, expires);
      }
    }
    clock += 2s;
  };
  knightbus::importer_t importer(sdk, "1", [&] {
    return clock;
  });
  importer.begin(exchange(), "127.0.0.1");
  for (int id = 1; id <= 8; ++id) {
    sdk.devices.push_back({{"key", {{"id", std::to_string(id)}, {"generation", "1"}}}, {"busy", false}});
  }
  importer.poll();
  EXPECT_GT(renewals, 1);
  const int attached_renewals = renewals;
  clock += 2s;
  importer.poll();
  EXPECT_GT(renewals, attached_renewals + 1);
  importer.stop();
}

TEST(KnightBus, InsufficientRenewalTimeNeverRevivesOrUsesTheLease) {
  control sdk;
  auto clock = std::chrono::steady_clock::time_point {};
  knightbus::importer_t importer(sdk, "1", [&] {
    return clock;
  });
  importer.begin(exchange(), "127.0.0.1");
  clock += std::chrono::seconds(13);
  const auto calls = sdk.calls.size();
  EXPECT_THROW(importer.poll(), std::runtime_error);
  EXPECT_EQ(sdk.calls.size(), calls);
  importer.stop();
}

TEST(KnightBus, FailedRenewalStopsTheBatchBeforeMoreDeviceOperations) {
  control sdk;
  auto clock = std::chrono::steady_clock::time_point {};
  knightbus::importer_t importer(sdk, "1", [&] {
    return clock;
  });
  importer.begin(exchange(), "127.0.0.1");
  clock += std::chrono::seconds(3);
  sdk.fail = "renew_import";
  EXPECT_THROW(importer.poll(), std::runtime_error);
  EXPECT_EQ(sdk.calls.back().at("value").at("operation"), "renew_import");
  importer.stop();
}

TEST(KnightBus, MatchesMappedIpv4AddressesInEitherDirection) {
  for (const bool mapped_stream : {false, true}) {
    control sdk;
    knightbus::manager_t manager([&] {
      return std::make_unique<borrowed_control>(sdk);
    });
    manager.stream_started(1, "paired", mapped_stream ? "::ffff:192.0.2.1" : "192.0.2.1");
    std::promise<int> response;
    manager.setup("paired", mapped_stream ? "192.0.2.1" : "::ffff:192.0.2.1", exchange(), [&](int code, json) {
      response.set_value(code);
    });
    auto ready = response.get_future();
    ASSERT_EQ(ready.wait_for(std::chrono::seconds(3)), std::future_status::ready);
    EXPECT_EQ(ready.get(), 200);
    manager.shutdown();
    EXPECT_EQ(sdk.calls[2].at("value").at("usb"), "192.0.2.1:3337");
  }
}

TEST(KnightBus, ShutdownJoinsPendingSetupAndDestroysItsResponseBeforeReturning) {
  control sdk;
  std::promise<void> entered;
  std::promise<void> proceed;
  auto continuation = proceed.get_future();
  sdk.hook = [&](const std::string &operation) {
    if (operation == "lease_import") {
      entered.set_value();
      continuation.wait();
    }
  };
  knightbus::manager_t manager([&] {
    return std::make_unique<borrowed_control>(sdk);
  });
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
  EXPECT_EQ(sdk.calls.back().at("value").at("operation"), "release_import");
}
