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
#include <thread>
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
    json peer;  ///< Authenticated exporter.
    std::string target;  ///< Numeric stream address.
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
    struct Control {
      FakeSdk &sdk;  ///< State owned by the test.

      /**
       * @brief Bind the handle to its recorder.
       * @param sdk Test SDK.
       */
      explicit Control(FakeSdk &sdk):
          sdk(sdk) {}

      /** @brief Record cleanup on every exit, even if setup or notification failed. */
      ~Control() {
        sdk.calls.push_back("stop");
        sdk.released.release();
      }

      /** @brief Simulate an SDK operation that checks stream ownership. */
      void check(const std::function<bool()> &cancelled) {
        if (cancelled()) {
          sdk.saw_cancellation = true;
          throw std::runtime_error("cancelled activity");
        }
        if (sdk.calls.back() == sdk.fail) {
          throw std::runtime_error("activity failed");
        }
      }

      /** @brief Reserve the importer and simulate cancellation during setup. */
      json begin(const json &peer, const std::string &address, const std::function<bool()> &cancelled) {
        sdk.calls.push_back("begin_import");
        sdk.peer = peer;
        sdk.target = address;
        if (sdk.block_begin) {
          sdk.entered.release();
          EXPECT_TRUE(sdk.proceed.try_acquire_for(timeout));
        }
        check(cancelled);
        if (sdk.after_begin) {
          sdk.after_begin();
        }
        return sdk.identity;
      }

      /** @brief Model the blocking SDK call after a successful exchange. */
      void run(const std::function<bool()> &cancelled) {
        sdk.calls.push_back("run");
        if (sdk.during_poll) {
          sdk.during_poll();
        }
        check(cancelled);
        sdk.polled.release();
        while (!cancelled()) {
          std::this_thread::sleep_for(1ms);
        }
      }
    };
  };
}  // namespace

#ifdef SUNSHINE_KNIGHTBUS
TEST(KnightBus, BundledImporterRejectsUnauthenticatedIdentity) {
  const auto library = platf::appdata().parent_path().parent_path() / "tools" / "knightbus" / "knightbus.dll";
  const auto state = std::filesystem::temp_directory_path() / ("sunshine-usb-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  knightbus::sdk::session session;
  session.open(library, KB_IMPORT, state, KB_EMBEDDED);
  EXPECT_THROW(session.begin_import(exchange().at("exporter").dump(), address, knightbus::usb_port, knightbus::control_port, {}), knightbus::sdk::error);
  EXPECT_EQ(session.close(), KB_OK);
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

TEST(KnightBus, StorageExtensionOnlyAcceptsAnExplicitTrueFlag) {
  auto body = exchange();
  for (const auto &invalid : {json(false), json(nullptr), json(1), json("true")}) {
    body["storage"] = invalid;
    EXPECT_FALSE(knightbus::valid_request(body));
  }
  body["storage"] = true;
  EXPECT_TRUE(knightbus::valid_request(body));
  body["extra"] = true;
  EXPECT_FALSE(knightbus::valid_request(body));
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
      [this](const json &peer, const std::string &address, const auto &ready, const auto &cancelled) {
        ++opens;
        if (!available) {
          throw std::runtime_error("SDK unavailable");
        }
        FakeSdk::Control control(sdk);
        if (ready(control.begin(peer, address, cancelled))) {
          control.run(cancelled);
        }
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

TEST_F(UsbWorkerTest, SetupUsesStreamEndpointsAndEchoesNonce) {
  const auto request = exchange();
  const std::string ipv6 = "2001:db8::1";
  manager.stream_started(1, certificate, ipv6);
  std::promise<json> result;
  auto response = result.get_future();
  manager.setup(certificate, ipv6, request, [&](int status, json body) {
    EXPECT_EQ(status, 200);
    result.set_value(std::move(body));
  });
  ASSERT_EQ(response.wait_for(timeout), std::future_status::ready);
  const auto body = response.get();
  manager.shutdown();
  EXPECT_EQ(body.at("version"), 1);
  EXPECT_EQ(body.at("nonce"), request.at("nonce"));
  EXPECT_EQ(body.at("importer"), sdk.identity);
  EXPECT_FALSE(body.contains("storage"));
  EXPECT_EQ(sdk.target, ipv6);
  EXPECT_EQ(sdk.peer, request.at("exporter"));
}

TEST_F(UsbWorkerTest, StorageRequiresOptInAndAcknowledgesOnlyAnAuthorizedStream) {
  auto request = exchange();
  request["storage"] = true;
  const bool saved = config::usb.storage;
  config::usb.storage = false;
  manager.stream_started(1, certificate, address);
  EXPECT_EQ(submit(certificate, address, request).get(), 403);
  EXPECT_EQ(opens, 0);
  config::usb.storage = true;
  EXPECT_EQ(submit("wrong-owner", address, request).get(), 409);
  EXPECT_EQ(opens, 0);
  auto result = std::make_shared<std::promise<json>>();
  auto response = result->get_future();
  manager.setup(certificate, address, request, [result](int status, json body) {
    EXPECT_EQ(status, 200);
    result->set_value(std::move(body));
  });
  config::usb.storage = saved;
  ASSERT_EQ(response.wait_for(timeout), std::future_status::ready);
  EXPECT_EQ(response.get().at("storage"), true);
  manager.shutdown();
}

TEST_F(UsbWorkerTest, RejectsInvalidAddressesBeforeSdkCalls) {
  for (const auto *peer : {"0.0.0.0", "224.0.0.1", "::", "ff02::1", "invalid"}) {
    EXPECT_EQ(setup(peer), 400);
  }
  EXPECT_EQ(opens, 0);
}

TEST_F(UsbWorkerTest, RejectsSecondExchangeOnActiveStream) {
  manager.stream_started(1, certificate, address);
  ASSERT_EQ(setup(), 200);
  EXPECT_EQ(setup(), 409);
  manager.shutdown();
  EXPECT_EQ(opens, 1);
}

TEST_F(UsbWorkerTest, FailedPublicationReleasesImporterWithoutAttachment) {
  manager.stream_started(1, certificate, address);
  sdk.after_begin = [&] {
    manager.stream_stopped(1);
  };
  EXPECT_EQ(setup(), 503);
  manager.shutdown();
  EXPECT_EQ(sdk.calls, (operations {"begin_import", "stop"}));
}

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

TEST_F(UsbWorkerTest, ReleasesResponseBeforeRunAndActivityOnStreamStop) {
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

TEST_F(UsbWorkerTest, FailedRunStillCleansUp) {
  sdk.fail = "run";
  manager.stream_started(1, certificate, address);
  ASSERT_EQ(setup(), 200);
  manager.shutdown();
  EXPECT_EQ(sdk.calls.back(), "stop");
}

TEST_F(UsbWorkerTest, MappedStreamMatchesIpv4Request) {
  manager.stream_started(1, certificate, "::ffff:192.0.2.1");
  ASSERT_EQ(setup(), 200);
  manager.shutdown();
  EXPECT_EQ(sdk.target, "192.0.2.1");
}

TEST_F(UsbWorkerTest, MappedRequestMatchesIpv4Stream) {
  manager.stream_started(1, certificate, address);
  ASSERT_EQ(setup("::ffff:192.0.2.1"), 200);
  manager.shutdown();
  EXPECT_EQ(sdk.target, "192.0.2.1");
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

TEST_P(UsbRevocationTest, RevocationDuringRunReleasesSession) {
  ASSERT_EQ(setup(), 200);
  ASSERT_TRUE(sdk.polled.try_acquire_for(timeout));
  revoke();
  ASSERT_TRUE(sdk.released.try_acquire_for(timeout));
  EXPECT_EQ(sdk.calls, (operations {"begin_import", "run", "stop"}));
}

TEST_P(UsbRevocationTest, RevocationCancelsAnInFlightSdkOperation) {
  sdk.during_poll = [&] {
    revoke();
  };
  ASSERT_EQ(setup(), 200);
  ASSERT_TRUE(sdk.released.try_acquire_for(timeout));
  EXPECT_TRUE(sdk.saw_cancellation);
  EXPECT_EQ(sdk.calls, (operations {"begin_import", "run", "stop"}));
}

INSTANTIATE_TEST_SUITE_P(
  PairingChanges,
  UsbRevocationTest,
  testing::Values(PairingChange::unpair, PairingChange::disable, PairingChange::erase_all, PairingChange::duplicate)
);
