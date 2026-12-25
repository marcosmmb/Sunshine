/**
 * @file src/platform/windows/knightbus.h
 * @brief Select the USB importer before exchanging peer identities.
 */
#pragma once

// standard includes
#include <filesystem>
#include <stdexcept>

namespace knightbus {
  /**
   * @brief Open a host capable of acquiring the machine-wide USB/IP controller lock.
   * @param client SDK client to initialize.
   * @param library Absolute path to Sunshine's bundled DLL.
   * @param administrator Whether the current token has enabled administrator rights.
   * @param local_data Windows local application data directory for the embedded host.
   */
  template<class Client>
  void open_importer(Client &client, const std::filesystem::path &library, bool administrator, const wchar_t *local_data) {
    // Opening the driver or leasing an importer succeeds even with a filtered
    // token. Only attachment checks the protected controller admission lock.
    if (!administrator) {
      client.open(library, R"(\\.\pipe\knightbus-control)");
      return;
    }

    if (!local_data || !std::filesystem::path(local_data).is_absolute()) {
      throw std::runtime_error("Missing local application data directory");
    }
    const auto profile = std::filesystem::path(local_data) / "Sunshine";
    std::filesystem::create_directories(profile);
    client.open_embedded(library, profile / "KnightBus");
  }
}  // namespace knightbus
