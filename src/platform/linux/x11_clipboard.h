/**
 * @file src/platform/linux/x11_clipboard.h
 * @brief Plain-text clipboard ownership for the X11 desktop session.
 */
#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

namespace platf::x11_clipboard {
  /** @brief Keyboard shortcut the active X11 application uses for paste. */
  enum class paste_shortcut_e {
    ctrl_v,  ///< Conventional application paste.
    ctrl_shift_v,  ///< GNOME Terminal paste.
  };

  /** @brief X11 window and keyboard shortcut paired with a clipboard offer. */
  struct paste_target_t {
    std::uint32_t window;  ///< Active X11 window when the offer was made.
    paste_shortcut_e shortcut;  ///< Paste shortcut used by that window.
  };

  /**
   * @brief Offer UTF-8 text to the active X11 desktop clipboard.
   * @param text Validated UTF-8 text. An empty value preserves the current selection.
   * @param expected_generation Preserve the current selection if its ownership has changed since this generation.
   * @return Focused paste target, or no target when focus or ownership is unavailable.
   */
  std::optional<paste_target_t> offer(std::string_view text, std::optional<std::uint64_t> expected_generation = std::nullopt);

  /**
   * @brief Snapshot the CLIPBOARD selection generation after synchronizing X11 events.
   * @return Current generation when XFixes selection notifications are available.
   */
  std::optional<std::uint64_t> selection_generation();

  /** @brief Check whether this desktop supports CLIPBOARD selection notifications. */
  bool tracks_selection();

  /**
   * @brief Verify that the receiving window still has focus before sending paste keys.
   * @param window Window returned by offer().
   * @return True if the target remains active.
   */
  bool is_active_window(std::uint32_t window);

  /**
   * @brief Check the configured X11 desktop's active application class.
   * @param application_class Class name from the top-level window's WM_CLASS property.
   * @return True when that application is active.
   */
  bool has_active_window_class(std::string_view application_class);
}  // namespace platf::x11_clipboard
