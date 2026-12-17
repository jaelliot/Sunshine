/**
 * @file tests/unit/test_nvhttp_client_auth.cpp
 * @brief Test exact paired-client certificate authorization and persistence.
 */

#include "../certificate_test_utils.h"
#include "../tests_common.h"

// standard includes
#include <atomic>
#include <filesystem>
#include <latch>
#include <thread>
#include <vector>

#include <boost/property_tree/json_parser.hpp>

// local includes
#include <src/config.h>
#include <src/httpcommon.h>
#include <src/nvhttp.h>
#include <src/process.h>
#include <src/rtsp.h>

namespace fs = std::filesystem;

/**
 * @brief Isolate paired-client authorization tests from the user's Sunshine state.
 */
class ClientAuthorizationTest: public BaseTest {
protected:
  /**
   * @brief Redirect persisted client state to the test build directory.
   */
  void SetUp() override {
    BaseTest::SetUp();
    original_state_file = config::nvhttp.file_state;
    original_fresh_state = config::sunshine.flags[config::flag::FRESH_STATE];
    state_file = fs::path {SUNSHINE_TEST_BIN_DIR} / "client_authorization_state.json";

    config::nvhttp.file_state = state_file.string();
    config::sunshine.flags[config::flag::FRESH_STATE] = false;
    nvhttp::test_support::reset_client_state();

    std::error_code remove_error;
    fs::remove(state_file, remove_error);
    fs::remove(state_file.string() + ".lock", remove_error);
  }

  /**
   * @brief Remove test state and restore the caller's configuration.
   */
  void TearDown() override {
    rtsp_stream::cancel_pending_launch();
    rtsp_stream::terminate_sessions();
    if (proc::proc.running() > 0) {
      proc::proc.terminate();
    }
    if (added_app) {
      proc::proc.get_apps().pop_back();
    }
    nvhttp::test_support::reset_client_state();
    std::error_code remove_error;
    fs::remove(state_file, remove_error);

    config::nvhttp.file_state = original_state_file;
    config::sunshine.flags[config::flag::FRESH_STATE] = original_fresh_state;
    BaseTest::TearDown();
  }

  void load_duplicate_record(bool enabled) {
    boost::property_tree::ptree state;
    boost::property_tree::read_json(state_file.string(), state);
    auto &devices = state.get_child("root.named_devices");
    auto duplicate = devices.front().second;
    duplicate.put("uuid", "legacy-duplicate");
    duplicate.put("enabled", enabled);
    devices.push_back({"", duplicate});
    boost::property_tree::write_json(state_file.string(), state);
    nvhttp::test_support::reload_client_state();
  }

  void make_state_unwritable() {
    config::nvhttp.file_state = (state_file / "impossible-state.json").string();
  }

  void restore_state_path() {
    config::nvhttp.file_state = state_file.string();
  }

  static constexpr int fixture_app_id = 19747;

  void add_desktop_fixture() {
    proc::ctx_t app {};
    app.id = std::to_string(fixture_app_id);
    app.name = "Authorization test desktop";
    proc::proc.get_apps().push_back(std::move(app));
    added_app = true;
  }

  static std::shared_ptr<std::FILE> make_lease() {
    return {std::tmpfile(), [](auto *file) {
      if (file) {
        std::fclose(file);
      }
    }};
  }

  void revoke_during_preparation(bool unpair, bool resume) {
    const auto credentials = test_utils::certificates::generate_ca_credentials();
    const auto uuid = nvhttp::test_support::add_client("preparing", credentials.x509, true);
    ASSERT_FALSE(uuid.empty());
    add_desktop_fixture();
    if (resume) {
      // A desktop started elsewhere must survive the aborted resume.
      ASSERT_EQ(proc::proc.execute(fixture_app_id, std::make_shared<rtsp_stream::launch_session_t>()), 0);
    }

    auto lease = make_lease();
    ASSERT_TRUE(lease);
    const std::weak_ptr<std::FILE> lease_observer = lease;
    std::latch preparing {1};
    std::latch revoked {1};
    bool display_prepared = false;
    bool commit_called = false;
    int status = 0;
    std::jthread request([&] {
      status = nvhttp::test_support::prepare_client_launch(credentials.x509, std::move(lease), [&] {
        display_prepared = true;
        preparing.count_down();
        revoked.wait();
        return true;
      }, [&] { display_prepared = false; }, [&] {
        commit_called = true;
        return 0;
      }, resume ? 0 : fixture_app_id);
    });

    preparing.wait();
    EXPECT_TRUE(unpair ? nvhttp::unpair_client(uuid) : nvhttp::set_client_enabled(uuid, false));
    EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(credentials.x509));
    if (!unpair) {
      EXPECT_TRUE(nvhttp::set_client_enabled(uuid, true));
    }
    revoked.count_down();
    request.join();

    EXPECT_EQ(status, 401);
    EXPECT_FALSE(display_prepared);
    EXPECT_FALSE(commit_called);
    EXPECT_FALSE(rtsp_stream::has_pending_launch());
    EXPECT_TRUE(lease_observer.expired());
    EXPECT_EQ(proc::proc.running(), resume ? fixture_app_id : 0);
  }

  void verify_cancel_rejected_after_revocation(bool unpair) {
    const auto caller = test_utils::certificates::generate_ca_credentials();
    const auto streamer = test_utils::certificates::generate_ca_credentials();
    const auto caller_uuid = nvhttp::test_support::add_client("cancel caller", caller.x509, true);
    ASSERT_FALSE(caller_uuid.empty());
    ASSERT_FALSE(nvhttp::test_support::add_client("streamer", streamer.x509, true).empty());
    ASSERT_TRUE(nvhttp::test_support::authorize_client_certificate(caller.x509));
    add_desktop_fixture();

    auto active_lease = make_lease();
    auto pending_lease = make_lease();
    ASSERT_TRUE(active_lease);
    ASSERT_TRUE(pending_lease);
    const std::weak_ptr<std::FILE> active_observer = active_lease;
    const std::weak_ptr<std::FILE> pending_observer = pending_lease;
    ASSERT_EQ(nvhttp::test_support::prepare_client_launch(streamer.x509, std::move(active_lease),
      [] { return true; }, [] {}, [] { return 0; }, fixture_app_id), 200);
    const auto active = rtsp_stream::test_support::pending_launch();
    ASSERT_TRUE(active);
    ASSERT_EQ(rtsp_stream::test_support::activate(*active), 200);
    rtsp_stream::launch_session_clear(active->id);

    ASSERT_EQ(nvhttp::test_support::prepare_client_launch(streamer.x509, std::move(pending_lease),
      [] { return true; }, [] {}, [] { return 0; }), 200);
    const auto pending = rtsp_stream::test_support::pending_launch();
    ASSERT_TRUE(pending);

    ASSERT_TRUE(unpair ? nvhttp::unpair_client(caller_uuid) : nvhttp::set_client_enabled(caller_uuid, false));
    EXPECT_FALSE(nvhttp::test_support::cancel_client(caller.x509));
    EXPECT_FALSE(nvhttp::test_support::cancel_client({}));
    EXPECT_EQ(rtsp_stream::session_count(), 1);
    EXPECT_EQ(rtsp_stream::test_support::pending_launch(), pending);
    EXPECT_EQ(proc::proc.running(), fixture_app_id);
    EXPECT_FALSE(active_observer.expired());
    EXPECT_FALSE(pending_observer.expired());

    ASSERT_TRUE(nvhttp::test_support::cancel_client(streamer.x509));
    EXPECT_EQ(rtsp_stream::session_count(), 0);
    EXPECT_FALSE(rtsp_stream::has_pending_launch());
    EXPECT_EQ(proc::proc.running(), 0);
    EXPECT_TRUE(active_observer.expired());
    EXPECT_TRUE(pending_observer.expired());
  }

private:
  bool added_app = false;
  fs::path state_file;  ///< Task-specific persisted state fixture.
  std::string original_state_file;  ///< State-file setting restored after each test.
  bool original_fresh_state;  ///< Fresh-state flag restored after each test.
};

TEST_F(ClientAuthorizationTest, CanonicalIdentityFailsClosedAndTracksEnableState) {
  const auto paired_credentials = test_utils::certificates::generate_ca_credentials();
  const auto crlf_certificate = test_utils::certificates::to_crlf_pem(paired_credentials.x509);
  const auto unknown_credentials = crypto::gen_creds("Sunshine Unknown Client", 2048);
  const auto uuid = nvhttp::test_support::add_client("paired", crlf_certificate, true);

  ASSERT_FALSE(uuid.empty());
  EXPECT_EQ(nvhttp::get_cert_by_uuid(uuid), paired_credentials.x509);
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(paired_credentials.x509));
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(crlf_certificate));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(unknown_credentials.x509));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate("not a certificate"));

  ASSERT_TRUE(nvhttp::set_client_enabled(uuid, false));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(paired_credentials.x509));
  ASSERT_TRUE(nvhttp::set_client_enabled(uuid, true));
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(paired_credentials.x509));
}

TEST_F(ClientAuthorizationTest, DerivedLeafDoesNotInheritPairedAuthorization) {
  const auto paired_credentials = test_utils::certificates::generate_ca_credentials();
  const auto derived_credentials = test_utils::certificates::generate_derived_leaf(paired_credentials);
  const auto uuid = nvhttp::test_support::add_client("paired issuer", paired_credentials.x509, true);

  ASSERT_FALSE(uuid.empty());
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(paired_credentials.x509));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(derived_credentials.x509));

  ASSERT_TRUE(nvhttp::set_client_enabled(uuid, false));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(paired_credentials.x509));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(derived_credentials.x509));
}

TEST_F(ClientAuthorizationTest, MultipleClientsPersistAndUnpairIndependently) {
  const auto enabled_credentials = test_utils::certificates::generate_ca_credentials("Sunshine Enabled Client");
  const auto disabled_credentials = crypto::gen_creds("Sunshine Disabled Client", 2048);
  const auto expired_credentials = test_utils::certificates::expire_credentials(
    test_utils::certificates::generate_ca_credentials("Sunshine Expired Client")
  );

  const auto enabled_uuid = nvhttp::test_support::add_client("enabled", enabled_credentials.x509, true);
  const auto disabled_uuid = nvhttp::test_support::add_client("disabled", disabled_credentials.x509, false);
  const auto expired_uuid = nvhttp::test_support::add_client("expired", expired_credentials.x509, true);
  ASSERT_FALSE(enabled_uuid.empty());
  ASSERT_FALSE(disabled_uuid.empty());
  ASSERT_FALSE(expired_uuid.empty());
  EXPECT_EQ(nvhttp::get_all_clients().size(), 3);

  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(enabled_credentials.x509));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(disabled_credentials.x509));
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(expired_credentials.x509));

  nvhttp::test_support::reset_client_state();
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(enabled_credentials.x509));
  nvhttp::test_support::reload_client_state();

  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(enabled_credentials.x509));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(disabled_credentials.x509));
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(expired_credentials.x509));

  ASSERT_TRUE(nvhttp::set_client_enabled(disabled_uuid, true));
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(disabled_credentials.x509));
  ASSERT_TRUE(nvhttp::unpair_client(enabled_uuid));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(enabled_credentials.x509));

  nvhttp::erase_all_clients();
  nvhttp::test_support::reset_client_state();
  nvhttp::test_support::reload_client_state();
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(disabled_credentials.x509));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(expired_credentials.x509));
}

TEST_F(ClientAuthorizationTest, RepeatedPairingUsesOnePersistentIdentity) {
  const auto credentials = test_utils::certificates::generate_ca_credentials();
  const auto uuid = nvhttp::test_support::add_client("first", credentials.x509, true);
  ASSERT_FALSE(uuid.empty());
  EXPECT_EQ(nvhttp::test_support::add_client("again", test_utils::certificates::to_crlf_pem(credentials.x509), true), uuid);
  EXPECT_EQ(nvhttp::get_all_clients().size(), 1);
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(credentials.x509));
}

TEST_F(ClientAuthorizationTest, LegacyDuplicatesRequireSuccessfulRepairPairing) {
  const auto credentials = test_utils::certificates::generate_ca_credentials();
  const auto uuid = nvhttp::test_support::add_client("first", credentials.x509, true);
  ASSERT_FALSE(uuid.empty());
  load_duplicate_record(true);

  EXPECT_EQ(nvhttp::get_all_clients().size(), 2);
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(credentials.x509));
  EXPECT_EQ(nvhttp::test_support::add_client("again", credentials.x509, true), uuid);
  nvhttp::test_support::reload_client_state();
  EXPECT_EQ(nvhttp::get_all_clients().size(), 1);
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(credentials.x509));
}

TEST_F(ClientAuthorizationTest, RepairPairingPreservesDisabledIdentity) {
  const auto credentials = test_utils::certificates::generate_ca_credentials();
  const auto uuid = nvhttp::test_support::add_client("first", credentials.x509, true);
  ASSERT_FALSE(uuid.empty());
  load_duplicate_record(false);

  EXPECT_TRUE(nvhttp::test_support::add_client("again", credentials.x509, true).empty());
  EXPECT_EQ(nvhttp::get_all_clients().size(), 2);
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(credentials.x509));
}

TEST_F(ClientAuthorizationTest, FailedSavePreservesCurrentAndPersistedPairing) {
  const auto credentials = test_utils::certificates::generate_ca_credentials();
  const auto uuid = nvhttp::test_support::add_client("original", credentials.x509, true);
  ASSERT_FALSE(uuid.empty());

  make_state_unwritable();
  EXPECT_FALSE(nvhttp::set_client_enabled(uuid, false));
  EXPECT_FALSE(nvhttp::unpair_client(uuid));
  EXPECT_FALSE(nvhttp::erase_all_clients());
  EXPECT_TRUE(nvhttp::test_support::add_client("retry", credentials.x509, true).empty());
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(credentials.x509));

  restore_state_path();
  nvhttp::test_support::reload_client_state();
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(credentials.x509));
}

TEST_F(ClientAuthorizationTest, WebCredentialsAndPairingsShareOneStateFile) {
  const auto credentials = test_utils::certificates::generate_ca_credentials();
  const auto uuid = nvhttp::test_support::add_client("original", credentials.x509, true);
  ASSERT_FALSE(uuid.empty());
  std::jthread credential_update([] {
    EXPECT_EQ(http::save_user_creds(config::nvhttp.file_state, "fixture-user", "fixture-password"), 0);
  });
  EXPECT_TRUE(nvhttp::set_client_enabled(uuid, false));
  credential_update.join();

  boost::property_tree::ptree state;
  boost::property_tree::read_json(config::nvhttp.file_state, state);
  EXPECT_EQ(state.get<std::string>("username"), "fixture-user");
  nvhttp::test_support::reload_client_state();
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(credentials.x509));
  EXPECT_EQ(nvhttp::get_cert_by_uuid(uuid), credentials.x509);
}

TEST_F(ClientAuthorizationTest, ConcurrentStateChangesRemainConsistent) {
  const auto credentials = test_utils::certificates::generate_ca_credentials();
  const auto uuid = nvhttp::test_support::add_client("concurrent", credentials.x509, true);
  ASSERT_FALSE(uuid.empty());

  std::atomic_bool operations_succeeded {true};
  std::vector<std::jthread> workers;
  for (std::size_t worker = 0; worker < 4; ++worker) {
    workers.emplace_back([&operations_succeeded, uuid, certificate = credentials.x509, worker]() {
      for (std::size_t iteration = 0; iteration < 8; ++iteration) {
        if (!nvhttp::set_client_enabled(uuid, (worker + iteration) % 2 == 0)) {
          operations_succeeded = false;
        }
        static_cast<void>(nvhttp::test_support::authorize_client_certificate(certificate));
      }
    });
  }
  workers.clear();

  EXPECT_TRUE(operations_succeeded);
  ASSERT_TRUE(nvhttp::set_client_enabled(uuid, false));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(credentials.x509));
}


TEST_F(ClientAuthorizationTest, DisableDuringLaunchPreparation) {
  revoke_during_preparation(false, false);
}

TEST_F(ClientAuthorizationTest, UnpairDuringLaunchPreparation) {
  revoke_during_preparation(true, false);
}

TEST_F(ClientAuthorizationTest, DisableDuringResumePreparation) {
  revoke_during_preparation(false, true);
}

TEST_F(ClientAuthorizationTest, UnpairDuringResumePreparation) {
  revoke_during_preparation(true, true);
}

TEST_F(ClientAuthorizationTest, DisableCancelsPendingAppAndReenableDoesNotReviveHandoff) {
  const auto credentials = test_utils::certificates::generate_ca_credentials();
  const auto uuid = nvhttp::test_support::add_client("pending", credentials.x509, true);
  ASSERT_FALSE(uuid.empty());
  add_desktop_fixture();
  auto lease = make_lease();
  ASSERT_TRUE(lease);
  const std::weak_ptr<std::FILE> lease_observer = lease;

  ASSERT_EQ(nvhttp::test_support::prepare_client_launch(credentials.x509, std::move(lease),
    [] { return true; }, [] {}, [] { return 0; }, fixture_app_id), 200);
  ASSERT_EQ(proc::proc.running(), fixture_app_id);
  const auto stale = rtsp_stream::test_support::pending_launch();
  ASSERT_TRUE(stale);

  ASSERT_TRUE(nvhttp::set_client_enabled(uuid, false));
  EXPECT_FALSE(rtsp_stream::has_pending_launch());
  EXPECT_TRUE(lease_observer.expired());
  EXPECT_EQ(proc::proc.running(), 0);

  ASSERT_TRUE(nvhttp::set_client_enabled(uuid, true));
  ASSERT_EQ(nvhttp::test_support::prepare_client_launch(credentials.x509, make_lease(),
    [] { return true; }, [] {}, [] { return 0; }, fixture_app_id), 200);
  EXPECT_EQ(rtsp_stream::test_support::activate(*stale), 403);
  const auto fresh = rtsp_stream::test_support::pending_launch();
  ASSERT_TRUE(fresh);
  EXPECT_EQ(rtsp_stream::test_support::activate(*fresh), 200);
  EXPECT_EQ(rtsp_stream::test_support::activate(*fresh), 403);
}

TEST_F(ClientAuthorizationTest, TargetedUnpairStopsActiveSessionAndPreservesOtherClient) {
  const auto first = test_utils::certificates::generate_ca_credentials();
  const auto second = test_utils::certificates::generate_ca_credentials();
  const auto first_uuid = nvhttp::test_support::add_client("first", first.x509, true);
  const auto second_uuid = nvhttp::test_support::add_client("second", second.x509, true);
  ASSERT_FALSE(first_uuid.empty());
  ASSERT_FALSE(second_uuid.empty());
  add_desktop_fixture();

  auto first_lease = make_lease();
  auto second_lease = make_lease();
  ASSERT_TRUE(first_lease);
  ASSERT_TRUE(second_lease);
  const std::weak_ptr<std::FILE> first_observer = first_lease;
  const std::weak_ptr<std::FILE> second_observer = second_lease;
  ASSERT_EQ(nvhttp::test_support::prepare_client_launch(first.x509, std::move(first_lease),
    [] { return true; }, [] {}, [] { return 0; }, fixture_app_id), 200);
  const auto active = rtsp_stream::test_support::pending_launch();
  ASSERT_TRUE(active);
  ASSERT_EQ(rtsp_stream::test_support::activate(*active), 200);
  rtsp_stream::launch_session_clear(active->id);

  ASSERT_EQ(nvhttp::test_support::prepare_client_launch(second.x509, std::move(second_lease),
    [] { ADD_FAILURE() << "Resume must not prepare the display while a stream is active"; return false; },
    [] {}, [] { return 0; }), 200);
  const auto resume = rtsp_stream::test_support::pending_launch();
  ASSERT_TRUE(resume);
  ASSERT_EQ(rtsp_stream::test_support::activate(*resume), 200);
  rtsp_stream::launch_session_clear(resume->id);

  ASSERT_TRUE(nvhttp::unpair_client(first_uuid));
  EXPECT_EQ(rtsp_stream::session_count(), 1);
  EXPECT_TRUE(first_observer.expired());
  EXPECT_FALSE(second_observer.expired());
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(second.x509));
  EXPECT_EQ(proc::proc.running(), fixture_app_id);
}

TEST_F(ClientAuthorizationTest, BulkUnpairStopsActiveAndPendingSessionsAfterSuccessfulSave) {
  const auto first = test_utils::certificates::generate_ca_credentials();
  const auto second = test_utils::certificates::generate_ca_credentials();
  const auto first_uuid = nvhttp::test_support::add_client("active", first.x509, true);
  const auto second_uuid = nvhttp::test_support::add_client("pending", second.x509, true);
  ASSERT_FALSE(first_uuid.empty());
  ASSERT_FALSE(second_uuid.empty());
  add_desktop_fixture();

  auto active_lease = make_lease();
  auto pending_lease = make_lease();
  ASSERT_TRUE(active_lease);
  ASSERT_TRUE(pending_lease);
  const std::weak_ptr<std::FILE> active_observer = active_lease;
  const std::weak_ptr<std::FILE> pending_observer = pending_lease;
  ASSERT_EQ(nvhttp::test_support::prepare_client_launch(first.x509, std::move(active_lease),
    [] { return true; }, [] {}, [] { return 0; }, fixture_app_id), 200);
  const auto active = rtsp_stream::test_support::pending_launch();
  ASSERT_TRUE(active);
  ASSERT_EQ(rtsp_stream::test_support::activate(*active), 200);
  rtsp_stream::launch_session_clear(active->id);
  ASSERT_EQ(nvhttp::test_support::prepare_client_launch(second.x509, std::move(pending_lease),
    [] { return true; }, [] {}, [] { return 0; }), 200);
  const auto pending = rtsp_stream::test_support::pending_launch();
  ASSERT_TRUE(pending);

  make_state_unwritable();
  EXPECT_FALSE(nvhttp::set_client_enabled(first_uuid, false));
  EXPECT_FALSE(nvhttp::unpair_client(second_uuid));
  EXPECT_FALSE(nvhttp::erase_all_clients());
  EXPECT_EQ(rtsp_stream::session_count(), 1);
  EXPECT_TRUE(rtsp_stream::has_pending_launch());
  EXPECT_FALSE(active_observer.expired());
  EXPECT_FALSE(pending_observer.expired());
  EXPECT_EQ(proc::proc.running(), fixture_app_id);

  restore_state_path();
  ASSERT_TRUE(nvhttp::erase_all_clients());
  EXPECT_EQ(rtsp_stream::session_count(), 0);
  EXPECT_FALSE(rtsp_stream::has_pending_launch());
  EXPECT_EQ(rtsp_stream::test_support::activate(*pending), 403);
  EXPECT_TRUE(active_observer.expired());
  EXPECT_TRUE(pending_observer.expired());
  EXPECT_EQ(proc::proc.running(), 0);
  nvhttp::test_support::reload_client_state();
  EXPECT_TRUE(nvhttp::get_all_clients().empty());
}

TEST_F(ClientAuthorizationTest, DisabledTlsIdentityCannotCancelAnotherClientsWork) {
  verify_cancel_rejected_after_revocation(false);
}

TEST_F(ClientAuthorizationTest, UnpairedTlsIdentityCannotCancelAnotherClientsWork) {
  verify_cancel_rejected_after_revocation(true);
}

TEST_F(ClientAuthorizationTest, ReenableRequiresFreshCancelGrant) {
  const auto caller = test_utils::certificates::generate_ca_credentials();
  const auto streamer = test_utils::certificates::generate_ca_credentials();
  const auto caller_uuid = nvhttp::test_support::add_client("cancel caller", caller.x509, true);
  ASSERT_FALSE(caller_uuid.empty());
  ASSERT_FALSE(nvhttp::test_support::add_client("streamer", streamer.x509, true).empty());
  ASSERT_EQ(nvhttp::test_support::prepare_client_launch(streamer.x509, make_lease(),
    [] { return true; }, [] {}, [] { return 0; }), 200);

  // Revoke and re-enable after this request captures its grant, before it commits.
  EXPECT_FALSE(nvhttp::test_support::cancel_client(caller.x509, [&] {
    EXPECT_TRUE(nvhttp::set_client_enabled(caller_uuid, false));
    EXPECT_TRUE(nvhttp::set_client_enabled(caller_uuid, true));
  }));
  EXPECT_TRUE(rtsp_stream::has_pending_launch());

  make_state_unwritable();
  const auto cancelled = nvhttp::test_support::cancel_client(caller.x509, [&] {
    EXPECT_FALSE(nvhttp::set_client_enabled(caller_uuid, false));
    EXPECT_FALSE(nvhttp::unpair_client(caller_uuid));
  });
  restore_state_path();
  EXPECT_TRUE(cancelled);
  EXPECT_FALSE(rtsp_stream::has_pending_launch());
}
