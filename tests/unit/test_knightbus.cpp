/**
 * @file tests/unit/test_knightbus.cpp
 * @brief KnightBus identity, ownership and cancellation regressions.
 */
// test includes
#include "../tests_common.h"

// standard includes
#include <chrono>
#include <filesystem>
#include <functional>
#include <future>
#include <memory>
#include <semaphore>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#ifdef SUNSHINE_KNIGHTBUS
  // lib includes
  // clang-format off
  #include <winsock2.h>  // Before knightbus.hpp includes windows.h.
  #include <knightbus.hpp>
// clang-format on
#endif

// local includes
#include "src/config.h"
#include "src/crypto.h"
#include "src/knightbus.h"
#include "src/nvhttp.h"
#include "src/platform/common.h"

#ifdef SUNSHINE_KNIGHTBUS
  #include "src/platform/windows/knightbus.h"
#endif

namespace {
  using namespace std::chrono_literals;
  using knightbus::json;
  using operations = std::vector<std::string>;  ///< Ordered SDK activity names.
  constexpr auto timeout = 5s;  ///< Bound waits for the worker, including its two-second heartbeat.
  constexpr auto address = "192.0.2.1";  ///< Stream peer shared by setup and registration.

  /**
   * @brief Build a client exchange with distinct, synthetic hex fields.
   * @return A valid application envelope. Certificate verification belongs to the real SDK.
   */
  json exchange() {
    return {
      {"version", 1},
      {"nonce", std::string(64, 'a')},
      {"exporter", {{"certificate", "abcd"}, {"fingerprint", std::string(64, 'b')}}},
      {"usb_port", 3337},
      {"control_port", 3338}
    };
  }

  /**
   * @brief Script SDK events and retain observations after the worker closes its handle.
   */
  struct FakeSdk {
    json identity = {{"certificate", "cafe"}, {"fingerprint", std::string(64, 'c')}};  ///< Local SDK identity.
    json begin_command;  ///< Import endpoints and exporter.
    operations calls;  ///< Read only after shutdown or from the calling thread.
    std::string fail;  ///< Operation to fail after dispatch.
    bool saw_cancellation = false;  ///< Whether an SDK operation observed cancellation.
    std::function<void()> after_begin;  ///< Run after the SDK's last setup cancellation check.
    std::function<void()> during_poll;  ///< Run before the SDK checks for in-flight cancellation.
    std::counting_semaphore<> polled {0};  ///< Completed polls.
    std::counting_semaphore<> released {0};  ///< Completed releases.
    bool block_begin = false;  ///< Pause setup until the test permits it to finish.
    std::binary_semaphore entered {0};  ///< Setup is waiting for the test.
    std::binary_semaphore proceed {0};  ///< Permit setup to continue.

    /**
     * @brief Give the importer its own handle to the test's scripted SDK.
     */
    struct Control: knightbus::control_t {
      FakeSdk &sdk;  ///< State owned by the test.

      /**
       * @brief Bind the handle to its recorder.
       * @param sdk Test SDK.
       */
      explicit Control(FakeSdk &sdk):
          sdk(sdk) {}

      /**
       * @brief Record the command and simulate the SDK's cancellation boundary.
       * @param request Activity command.
       * @param cancelled Application cancellation predicate.
       * @return Local identity for the setup response.
       */
      json call(const json &request, const std::function<bool()> &cancelled) override {
        const auto operation = request.at("operation").get<std::string>();
        sdk.calls.push_back(operation);
        if (operation == "begin_import") {
          sdk.begin_command = request;
          if (sdk.block_begin) {
            sdk.entered.release();
            EXPECT_TRUE(sdk.proceed.try_acquire_for(timeout));
          }
        } else if (operation == "poll" && sdk.during_poll) {
          sdk.during_poll();
        }

        if (cancelled && cancelled()) {
          sdk.saw_cancellation = true;
          throw std::runtime_error("cancelled activity");
        }
        if (operation == sdk.fail) {
          throw std::runtime_error("activity failed");
        }

        if (operation == "begin_import" && sdk.after_begin) {
          sdk.after_begin();
        } else if (operation == "poll") {
          sdk.polled.release();
        } else if (operation == "stop") {
          sdk.released.release();
        }
        return {{"identity", sdk.identity}};
      }
    };
  };
}  // namespace

#ifdef SUNSHINE_KNIGHTBUS
namespace {
  /** @brief Record host selection without opening a pipe or claiming a controller. */
  struct RecordingClient {
    std::string endpoint;  ///< Selected service pipe.
    std::filesystem::path state;  ///< Selected embedded identity.
    bool fail_service = false;  ///< Simulate a missing service.

    /** @brief Record the service request or report that it failed. */
    void open(const std::filesystem::path &, const std::string &pipe) {
      endpoint = pipe;
      if (fail_service) {
        throw std::runtime_error("service unavailable");
      }
    }

    /** @brief Record an embedded host request. */
    void open_embedded(const std::filesystem::path &, const std::filesystem::path &profile) {
      state = profile;
    }
  };
}  // namespace

TEST(KnightBus, LimitedTokenUsesServiceEvenWithoutLocalProfile) {
  RecordingClient client;
  knightbus::open_importer(client, "knightbus.dll", false, nullptr);
  EXPECT_EQ(client.endpoint, R"(\\.\pipe\knightbus-control)");
  EXPECT_TRUE(client.state.empty());
}

TEST(KnightBus, MissingServiceNeverStartsUnprivilegedImporter) {
  RecordingClient client;
  client.fail_service = true;
  const auto temp = std::filesystem::temp_directory_path();
  EXPECT_THROW(knightbus::open_importer(client, "knightbus.dll", false, temp.c_str()), std::runtime_error);
  EXPECT_TRUE(client.state.empty());
}

TEST(KnightBus, BundledImporterStartsIdleAndRetainsIdentity) {
  const auto library = platf::appdata().parent_path().parent_path() / "tools" / "knightbus" / "knightbus.dll";
  const auto state = std::filesystem::temp_directory_path() / ("sunshine-usb-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  knightbus::sdk::client client;
  const auto status = [&]() {
    knightbus::open_importer(client, library, true, state.c_str());
    const auto info = json::parse(client.call(R"({"kind":"control","value":["host-status"]})", std::chrono::duration_cast<std::chrono::milliseconds>(timeout).count()));
    EXPECT_EQ(client.close(), KB_OK);
    return info.at("host").at("value");
  };
  const auto first = status();
  EXPECT_EQ(first.at("role"), "idle");
  EXPECT_EQ(first.at("importer"), true);
  const auto reopened = status();
  EXPECT_EQ(first.at("fingerprint"), reopened.at("fingerprint"));
  std::filesystem::remove_all(state);
}
#endif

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

TEST(KnightBus, DisabledImporterRejectsSetupWithoutLoadingSdk) {
  const bool original = config::usb.enabled;
  config::usb.enabled = false;
  int status = 0;
  knightbus::stream_started(1, "paired", address);
  knightbus::setup("paired", address, exchange(), [&](int code, json) {
    status = code;
  });
  knightbus::stream_stopped(1);
  config::usb.enabled = original;
  EXPECT_EQ(status, 503);
}

TEST(KnightBus, SetupRequiresExactlyTheProtocolFields) {
  ASSERT_TRUE(knightbus::valid_request(exchange()));
  for (const auto field : {"version", "nonce", "exporter", "usb_port", "control_port"}) {
    auto request = exchange();
    request.erase(field);
    EXPECT_FALSE(knightbus::valid_request(request)) << field;
  }
  auto request = exchange();
  request["address"] = "another-host";
  EXPECT_FALSE(knightbus::valid_request(request));
  for (const auto field : {"version", "usb_port", "control_port"}) {
    auto changed = exchange();
    changed[field] = 80;
    EXPECT_FALSE(knightbus::valid_request(changed)) << field;
  }
}

TEST(KnightBus, NonceAndFingerprintRequireFixedWidthLowercaseHex) {
  for (const auto &invalid : json::array({nullptr, 42, "", "aa", "AA", "zz", std::string(64, 'A'), std::string(64, 'z')})) {
    auto request = exchange();
    request["nonce"] = invalid;
    EXPECT_FALSE(knightbus::valid_request(request)) << invalid;
    request = exchange();
    request["exporter"]["fingerprint"] = invalid;
    EXPECT_FALSE(knightbus::valid_request(request)) << invalid;
  }
}

TEST(KnightBus, CertificateRequiresBoundedWholeBytes) {
  auto request = exchange();
  auto &certificate = request["exporter"]["certificate"];
  for (const auto invalid : {"", "a", "AA", "gg"}) {
    certificate = invalid;
    EXPECT_FALSE(knightbus::valid_request(request)) << invalid;
  }
  certificate = std::string(2 * 16 * 1024, 'a');
  EXPECT_TRUE(knightbus::valid_request(request));
  certificate = certificate.get<std::string>() + "aa";
  EXPECT_FALSE(knightbus::valid_request(request));
  request["exporter"].erase("certificate");
  EXPECT_FALSE(knightbus::valid_request(request));
}

namespace {
  /**
   * @brief Run importer commands synchronously against a recording handle.
   */
  struct ImporterTest: BaseTest {
    FakeSdk sdk;  ///< Recorded activity.
    FakeSdk::Control control {sdk};  ///< Connection outliving the importer.
    bool cancelled = false;  ///< Simulated stream stop.
    knightbus::importer_t importer {control, [this] {
                                      return cancelled;
                                    }};  ///< Activity under test.
  };
}  // namespace

TEST_F(ImporterTest, SetupUsesStreamEndpointsAndEchoesNonce) {
  const auto request = exchange();
  const auto response = importer.begin(request, "2001:db8::1");
  EXPECT_EQ(response.at("version"), 1);
  EXPECT_EQ(response.at("nonce"), request.at("nonce"));
  EXPECT_EQ(response.at("importer"), sdk.identity);
  EXPECT_EQ(sdk.begin_command.at("usb"), "[2001:db8::1]:3337");
  EXPECT_EQ(sdk.begin_command.at("control"), "[2001:db8::1]:3338");
  EXPECT_EQ(sdk.begin_command.at("peer"), request.at("exporter"));
  EXPECT_THROW(importer.begin(request, address), std::invalid_argument);
  EXPECT_EQ(sdk.calls, operations {"begin_import"});
}

TEST_F(ImporterTest, OnlyAnOwnedActivityCanPollOrStop) {
  importer.poll();
  importer.begin(exchange(), address);
  importer.poll();
  importer.stop();
  importer.stop();
  importer.poll();
  EXPECT_EQ(sdk.calls, (operations {"begin_import", "poll", "stop"}));
}

TEST_F(ImporterTest, RejectsMalformedSetupBeforeSdkCalls) {
  auto request = exchange();
  request["version"] = 2;
  EXPECT_THROW(importer.begin(request, address), std::invalid_argument);
  EXPECT_THROW(importer.begin(exchange(), "0.0.0.0"), std::invalid_argument);
  EXPECT_THROW(importer.begin(exchange(), "224.0.0.1"), std::invalid_argument);
  EXPECT_TRUE(sdk.calls.empty());
}

TEST_F(ImporterTest, CancellationInterruptsPollButAllowsRelease) {
  importer.begin(exchange(), address);
  cancelled = true;
  EXPECT_THROW(importer.poll(), std::runtime_error);
  EXPECT_TRUE(sdk.saw_cancellation);
  importer.stop();
  EXPECT_EQ(sdk.calls, (operations {"begin_import", "poll", "stop"}));
}

namespace {
  /**
   * @brief Exercise the real manager and worker with a test-owned SDK.
   */
  struct UsbWorkerTest: BaseTest {
    FakeSdk sdk;  ///< Retained across worker shutdown.
    bool available = true;  ///< Simulate an unavailable SDK.
    int opens = 0;  ///< Number of SDK factory calls.
    std::string certificate = "paired";  ///< Default stream owner.
    std::weak_ptr<std::promise<int>> response;  ///< Lifetime of the last queued reply.

    knightbus::manager_t::authorize_t authorize = [](const auto &) {
      return true;
    };  ///< Tests can replace the policy before submitting work.

    knightbus::manager_t manager {
      [this] {
        ++opens;
        return available ? std::make_unique<FakeSdk::Control>(sdk) : nullptr;
      },
      [this](const auto &owner) {
        return authorize(owner);
      }
    };  ///< Destroyed before its test dependencies.

    /**
     * @brief Submit an exchange and keep the callback state alive across test failures.
     * @param owner Certificate presented by the client.
     * @param peer HTTPS peer address.
     * @param body Setup envelope.
     * @return Future HTTP status.
     */
    std::future<int> submit(const std::string &owner, const std::string &peer, json body) {
      auto result = std::make_shared<std::promise<int>>();
      response = result;
      auto status = result->get_future();
      manager.setup(owner, peer, std::move(body), [result](int code, json) {
        result->set_value(code);
      });
      return status;
    }

    /**
     * @brief Send a client exchange and bound the wait for its reply.
     * @param owner Client certificate.
     * @param peer HTTPS peer address.
     * @param body Setup envelope.
     * @return HTTP status.
     */
    int setup_as(const std::string &owner, const std::string &peer = address, json body = exchange()) {
      auto status = submit(owner, peer, std::move(body));
      if (status.wait_for(timeout) != std::future_status::ready) {
        ADD_FAILURE() << "USB setup timed out";
        return 0;
      }
      return status.get();
    }

    /**
     * @brief Send a valid exchange for the stream owner.
     * @param peer HTTPS peer address.
     * @return HTTP status.
     */
    int setup(const std::string &peer = address) {
      return setup_as(certificate, peer);
    }
  };
}  // namespace

TEST_F(UsbWorkerTest, RejectsUnownedAndAmbiguousStreamsBeforeOpeningSdk) {
  EXPECT_EQ(setup(), 409);
  manager.stream_started(1, "", address);
  EXPECT_EQ(setup_as(""), 409);

  manager.stream_started(1, certificate, address);
  EXPECT_EQ(setup_as("unknown"), 409);
  EXPECT_EQ(setup("192.0.2.2"), 409);
  EXPECT_EQ(setup_as(certificate, address, json::object()), 400);

  manager.stream_started(2, certificate, address);
  EXPECT_EQ(setup(), 409);
  manager.stream_stopped(1);
  manager.stream_stopped(2);
  manager.stream_stopped(3);
  EXPECT_EQ(setup(), 409);
  EXPECT_EQ(opens, 0);
}

TEST_F(UsbWorkerTest, ReleasesResponseBeforePollingAndActivityOnStreamStop) {
  manager.stream_started(1, certificate, address);
  manager.stream_started(2, "other", "192.0.2.2");
  ASSERT_EQ(setup(), 200);
  ASSERT_TRUE(sdk.polled.try_acquire_for(timeout));
  EXPECT_TRUE(response.expired());
  EXPECT_EQ(setup_as("other", "192.0.2.2"), 409);
  manager.stream_stopped(1);
  EXPECT_TRUE(sdk.released.try_acquire_for(timeout));
}

TEST_F(UsbWorkerTest, StreamStoppedDuringAuthorizationCannotOpenSdk) {
  manager.stream_started(1, certificate, address);
  authorize = [&](const auto &) {
    manager.stream_stopped(1);
    return true;
  };
  EXPECT_EQ(setup(), 503);
  EXPECT_EQ(opens, 0);
}

TEST_F(UsbWorkerTest, ReplacementStreamCannotInheritPendingSetup) {
  manager.stream_started(1, certificate, address);
  sdk.after_begin = [&] {
    manager.stream_started(1, certificate, address);
  };
  EXPECT_EQ(setup(), 503);
  manager.shutdown();
  EXPECT_EQ(sdk.calls, (operations {"begin_import", "stop"}));
}

TEST_F(UsbWorkerTest, MissingSdkFailsOnlyUsbAndShutdownRejectsFurtherSetup) {
  available = false;
  manager.stream_started(1, certificate, address);
  EXPECT_EQ(setup(), 503);
  manager.shutdown();
  EXPECT_EQ(setup(), 409);
}

TEST_F(UsbWorkerTest, FailedSetupStillReleasesPartialActivity) {
  sdk.fail = "begin_import";
  manager.stream_started(1, certificate, address);
  EXPECT_EQ(setup(), 503);
  manager.shutdown();
  EXPECT_EQ(sdk.calls, (operations {"begin_import", "stop"}));
}

TEST_F(UsbWorkerTest, DisconnectedClientReleasesActivityWithoutASecondReply) {
  manager.stream_started(1, certificate, address);
  int replies = 0;
  manager.setup(certificate, address, exchange(), [&](int status, json) {
    ++replies;
    EXPECT_EQ(status, 200);
    throw std::runtime_error("connection closed");
  });
  EXPECT_TRUE(sdk.released.try_acquire_for(timeout));
  manager.shutdown();
  EXPECT_EQ(replies, 1);
  EXPECT_EQ(sdk.calls, (operations {"begin_import", "stop"}));
}

TEST_F(UsbWorkerTest, FailedReleaseDoesNotAbortShutdown) {
  sdk.fail = "stop";
  manager.stream_started(1, certificate, address);
  ASSERT_EQ(setup(), 200);
  manager.shutdown();
  EXPECT_EQ(sdk.calls.back(), "stop");
}

TEST_F(UsbWorkerTest, MappedStreamMatchesIpv4Request) {
  manager.stream_started(1, certificate, "::ffff:192.0.2.1");
  ASSERT_EQ(setup(), 200);
  manager.shutdown();
  EXPECT_EQ(sdk.begin_command.at("usb"), "192.0.2.1:3337");
}

TEST_F(UsbWorkerTest, MappedRequestMatchesIpv4Stream) {
  manager.stream_started(1, certificate, address);
  ASSERT_EQ(setup("::ffff:192.0.2.1"), 200);
  manager.shutdown();
  EXPECT_EQ(sdk.begin_command.at("usb"), "192.0.2.1:3337");
}

TEST_F(UsbWorkerTest, ShutdownWaitsForPendingSetupAndReleasesItsResponse) {
  sdk.block_begin = true;
  manager.stream_started(1, certificate, address);
  auto status = submit(certificate, address, exchange());
  ASSERT_TRUE(sdk.entered.try_acquire_for(timeout));
  auto stopped = std::async(std::launch::async, [&] {
    manager.shutdown();
  });
  EXPECT_EQ(stopped.wait_for(50ms), std::future_status::timeout);
  EXPECT_FALSE(response.expired());
  sdk.proceed.release();
  stopped.get();
  EXPECT_EQ(status.get(), 503);
  EXPECT_TRUE(response.expired());
  EXPECT_EQ(sdk.calls, (operations {"begin_import", "stop"}));
}

namespace {
  /**
   * @brief Ways an existing stream can lose its unique enabled pairing.
   */
  enum class PairingChange {
    unpair,  ///< Remove the owner.
    disable,  ///< Disable the owner.
    erase_all,  ///< Clear every pairing.
    duplicate  ///< Make the owner's identity ambiguous.
  };

  /**
   * @brief Run worker cancellation against real paired-client state.
   */
  struct UsbRevocationTest: UsbWorkerTest, testing::WithParamInterface<PairingChange> {
    std::string original_state;  ///< State-file setting restored after the test.
    std::string other;  ///< Unrelated paired identity.
    std::string client;  ///< Owner's pairing record.

    /**
     * @brief Pair two clients and register a stream owned by the first.
     */
    void SetUp() override {
      UsbWorkerTest::SetUp();
      authorize = nvhttp::is_client_authorized;
      original_state = config::nvhttp.file_state;
      config::nvhttp.file_state = (std::filesystem::path(SUNSHINE_TEST_BIN_DIR) / "usb_revocation.json").string();
      nvhttp::test_support::reset_client_state();
      certificate = crypto::gen_creds("USB owner", 2048).x509;
      client = nvhttp::test_support::add_client("owner", certificate, true);
      other = crypto::gen_creds("Other client", 2048).x509;
      nvhttp::test_support::add_client("other", other, true);
      manager.stream_started(1, certificate, address);
    }

    /**
     * @brief Join the worker before removing pairing state.
     */
    void TearDown() override {
      manager.shutdown();
      nvhttp::test_support::reset_client_state();
      std::filesystem::remove(config::nvhttp.file_state);
      config::nvhttp.file_state = original_state;
      UsbWorkerTest::TearDown();
    }

    /**
     * @brief Apply the selected pairing change while leaving the stream running.
     */
    void revoke() {
      switch (GetParam()) {
        case PairingChange::unpair:
          EXPECT_TRUE(nvhttp::unpair_client(client));
          break;
        case PairingChange::disable:
          EXPECT_TRUE(nvhttp::set_client_enabled(client, false));
          break;
        case PairingChange::erase_all:
          nvhttp::erase_all_clients();
          break;
        case PairingChange::duplicate:
          EXPECT_TRUE(nvhttp::test_support::duplicate_client(client));
          break;
      }
      EXPECT_FALSE(nvhttp::is_client_authorized(certificate));
      EXPECT_EQ(nvhttp::is_client_authorized(other), GetParam() != PairingChange::erase_all);
    }
  };
}  // namespace

TEST_P(UsbRevocationTest, RevokedOwnerCannotBeginQueuedSetup) {
  revoke();
  EXPECT_EQ(setup(), 503);
  EXPECT_EQ(opens, 0);
}

TEST_P(UsbRevocationTest, RevocationAfterSdkSetupPreventsSuccessReply) {
  sdk.after_begin = [&] {
    revoke();
  };
  EXPECT_EQ(setup(), 503);
  manager.shutdown();
  EXPECT_EQ(sdk.calls, (operations {"begin_import", "stop"}));
}

TEST_P(UsbRevocationTest, RevocationBetweenPollsReleasesActivityBeforeNextPoll) {
  ASSERT_EQ(setup(), 200);
  ASSERT_TRUE(sdk.polled.try_acquire_for(timeout));
  revoke();
  ASSERT_TRUE(sdk.released.try_acquire_for(timeout));
  EXPECT_EQ(sdk.calls, (operations {"begin_import", "poll", "stop"}));
}

TEST_P(UsbRevocationTest, RevocationCancelsAnInFlightSdkOperation) {
  sdk.during_poll = [&] {
    revoke();
  };
  ASSERT_EQ(setup(), 200);
  ASSERT_TRUE(sdk.released.try_acquire_for(timeout));
  EXPECT_TRUE(sdk.saw_cancellation);
  EXPECT_EQ(sdk.calls, (operations {"begin_import", "poll", "stop"}));
}

INSTANTIATE_TEST_SUITE_P(
  PairingChanges,
  UsbRevocationTest,
  testing::Values(PairingChange::unpair, PairingChange::disable, PairingChange::erase_all, PairingChange::duplicate)
);
