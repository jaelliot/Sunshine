/**
 * @file src/platform/linux/x11_clipboard.cpp
 * @brief Own and serve the X11 CLIPBOARD selection for a native paste.
 */
#include "x11_clipboard.h"

#ifdef SUNSHINE_BUILD_X11_CLIPBOARD_OWNERSHIP
  #include <xcb/xfixes.h>
#endif

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <poll.h>
#include <stop_token>
#include <string>
#include <thread>
#include <xcb/xcb.h>

namespace platf::x11_clipboard {
  namespace {
    template<class T>
    using reply_t = std::unique_ptr<T, decltype(&std::free)>;

    /** @brief X11 clipboard owner with a dedicated selection-event worker. */
    class clipboard_t {
    public:
      /** @brief Connect to the graphical session and create an invisible owner window. */
      clipboard_t() {
        int screen_index = 0;
        display.reset(xcb_connect(nullptr, &screen_index));
        if (!display || xcb_connection_has_error(display.get())) {
          return;
        }
        auto screen = xcb_setup_roots_iterator(xcb_get_setup(display.get()));
        for (; screen_index > 0 && screen.rem; --screen_index) {
          xcb_screen_next(&screen);
        }
        if (!screen.rem) {
          return;
        }
        root = screen.data->root;
        selection = intern("CLIPBOARD");
        targets = intern("TARGETS");
        utf8 = intern("UTF8_STRING");
        active_window_atom = intern("_NET_ACTIVE_WINDOW");
        if (selection == XCB_ATOM_NONE || targets == XCB_ATOM_NONE || utf8 == XCB_ATOM_NONE) {
          return;
        }

        const auto id = xcb_generate_id(display.get());
        const auto create = xcb_create_window_checked(display.get(), XCB_COPY_FROM_PARENT, id, root, 0, 0, 1, 1, 0, XCB_WINDOW_CLASS_INPUT_ONLY, XCB_COPY_FROM_PARENT, 0, nullptr);
        const reply_t<xcb_generic_error_t> error {xcb_request_check(display.get(), create), std::free};
        if (error) {
          return;
        }
        window = id;
#ifdef SUNSHINE_BUILD_X11_CLIPBOARD_OWNERSHIP
        const auto *extension = xcb_get_extension_data(display.get(), &xcb_xfixes_id);
        if (extension && extension->present) {
          const auto version = xcb_xfixes_query_version(display.get(), 5, 0);
          const reply_t<xcb_xfixes_query_version_reply_t> supported {xcb_xfixes_query_version_reply(display.get(), version, nullptr), std::free};
          if (supported && supported->major_version >= 2) {
            const auto watch = xcb_xfixes_select_selection_input_checked(display.get(), window, selection,
              XCB_XFIXES_SELECTION_EVENT_MASK_SET_SELECTION_OWNER |
                XCB_XFIXES_SELECTION_EVENT_MASK_SELECTION_WINDOW_DESTROY |
                XCB_XFIXES_SELECTION_EVENT_MASK_SELECTION_CLIENT_CLOSE);
            const reply_t<xcb_generic_error_t> watch_error {xcb_request_check(display.get(), watch), std::free};
            if (!watch_error) {
              selection_notify_event = extension->first_event + XCB_XFIXES_SELECTION_NOTIFY;
            }
          }
        }
#endif
        worker = std::jthread {[this](std::stop_token stop) {
          run(stop);
        }};
      }

      /** @brief Stop serving selection requests before closing the X connection. */
      ~clipboard_t() {
        if (worker.joinable()) {
          worker.request_stop();
          worker.join();
        }
      }

      /**
       * @brief Replace the offered text and synchronize ownership with the X server.
       * @param value Validated UTF-8 clipboard contents, or empty to paste the current selection.
       * @param expected_generation If supplied, replace the selection only while its generation matches.
       * @return Focused paste target after the offer is ready, or no target if a shortcut cannot be sent.
       */
      std::optional<paste_target_t> replace(std::string_view value, std::optional<std::uint64_t> expected_generation) {
        std::lock_guard lock {mutex};
        if (window == XCB_WINDOW_NONE || xcb_connection_has_error(display.get())) {
          return std::nullopt;
        }
        const auto focused = active_window();
        if (focused == XCB_WINDOW_NONE) {
          return std::nullopt;
        }
        if (!value.empty() && (!expected_generation || read_generation() == expected_generation)) {
          xcb_set_selection_owner(display.get(), window, selection, XCB_CURRENT_TIME);
          if (!owns_selection()) {
            return std::nullopt;
          }
          text.assign(value);
        }
        const auto shortcut = window_class(focused) == "Gnome-terminal" ? paste_shortcut_e::ctrl_shift_v : paste_shortcut_e::ctrl_v;
        return paste_target_t {focused, shortcut};
      }

      /** @brief Read the current selection generation on the shared X11 connection. */
      std::optional<std::uint64_t> selection_generation() {
        std::lock_guard lock {mutex};
        return read_generation();
      }

      /** @brief Whether selection notifications were enabled for this display. */
      bool tracks_selection() const {
        return selection_notify_event != 0 && !xcb_connection_has_error(display.get());
      }

      /**
       * @brief Compare the window that was active when the paste was requested with the currently active window.
       * @param expected Window ID returned for the clipboard offer.
       * @return True when focus is still on the expected window.
       */
      bool is_active_window(xcb_window_t expected) {
        std::lock_guard lock {mutex};
        return expected != XCB_WINDOW_NONE && active_window() == expected;
      }

      /**
       * @brief Read the active X11 window class without changing the clipboard.
       * @param application_class Class to match.
       * @return True if the active window has that exact class.
       */
      bool has_active_window_class(std::string_view application_class) {
        std::lock_guard lock {mutex};
        const auto focused = active_window();
        return focused != XCB_WINDOW_NONE && window_class(focused) == application_class;
      }

    private:
      /**
       * @brief Resolve an X11 selection or target atom.
       * @param name Atom name.
       * @return X11 atom ID or XCB_ATOM_NONE on failure.
       */
      xcb_atom_t intern(std::string_view name) const {
        const auto request = xcb_intern_atom(display.get(), false, name.size(), name.data());
        const reply_t<xcb_intern_atom_reply_t> atom {xcb_intern_atom_reply(display.get(), request, nullptr), std::free};
        return atom ? atom->atom : static_cast<xcb_atom_t>(XCB_ATOM_NONE);
      }

      /**
       * @brief Check the X server's current clipboard owner.
       * @return True when the invisible window owns the selection.
       */
      bool owns_selection() const {
        const auto request = xcb_get_selection_owner(display.get(), selection);
        const reply_t<xcb_get_selection_owner_reply_t> owner {xcb_get_selection_owner_reply(display.get(), request, nullptr), std::free};
        return owner && owner->owner == window;
      }

      /**
       * @brief Read the active top-level window.
       * @return The window ID, or XCB_WINDOW_NONE when unavailable.
       */
      xcb_window_t active_window() const {
        if (root == XCB_WINDOW_NONE || active_window_atom == XCB_ATOM_NONE || xcb_connection_has_error(display.get())) {
          return XCB_WINDOW_NONE;
        }
        const auto active_request = xcb_get_property(display.get(), false, root, active_window_atom, XCB_ATOM_WINDOW, 0, 1);
        const reply_t<xcb_get_property_reply_t> active {xcb_get_property_reply(display.get(), active_request, nullptr), std::free};
        if (!active || active->type != XCB_ATOM_WINDOW || active->format != 32 || active->value_len != 1 || active->bytes_after != 0) {
          return XCB_WINDOW_NONE;
        }

        xcb_window_t focused;
        std::memcpy(&focused, xcb_get_property_value(active.get()), sizeof(focused));
        return focused;
      }

      /**
       * @brief Read the application class of a top-level window.
       * @param focused The active window whose class is requested.
       * @return The class name, or an empty string when unavailable.
       */
      std::string window_class(xcb_window_t focused) const {
        const auto request = xcb_get_property(display.get(), false, focused, XCB_ATOM_WM_CLASS, XCB_ATOM_STRING, 0, 64);
        const reply_t<xcb_get_property_reply_t> property {xcb_get_property_reply(display.get(), request, nullptr), std::free};
        if (!property || property->type != XCB_ATOM_STRING || property->format != 8 || property->value_len < 2 || property->bytes_after != 0) {
          return {};
        }

        // WM_CLASS contains a NUL-terminated instance name followed by a NUL-terminated class name.
        auto names = std::string_view {static_cast<const char *>(xcb_get_property_value(property.get())), property->value_len};
        const auto separator = names.find('\0');
        if (separator >= names.size() - 1 || names.back() != '\0') {
          return {};
        }
        names.remove_suffix(1);
        return std::string {names.substr(separator + 1)};
      }

      /**
       * @brief Respond to a selection request with a supported target or an explicit failure.
       * @param request Selection request received from the X server.
       */
      void reply(const xcb_selection_request_event_t &request) {
        const auto property = request.property == XCB_ATOM_NONE ? request.target : request.property;
        xcb_selection_notify_event_t response {};
        response.response_type = XCB_SELECTION_NOTIFY;
        response.requestor = request.requestor;
        response.selection = request.selection;
        response.target = request.target;
        response.time = request.time;

        if (request.selection == selection && request.owner == window && !text.empty() && owns_selection()) {
          const bool ascii = std::ranges::all_of(text, [](unsigned char ch) {
            return ch < 0x80;
          });
          if (request.target == targets) {
            const std::array<xcb_atom_t, 3> offered {targets, utf8, XCB_ATOM_STRING};
            xcb_change_property(display.get(), XCB_PROP_MODE_REPLACE, request.requestor, property, XCB_ATOM_ATOM, 32, ascii ? 3 : 2, offered.data());
            response.property = property;
          } else if (request.target == utf8 || (ascii && request.target == XCB_ATOM_STRING)) {
            xcb_change_property(display.get(), XCB_PROP_MODE_REPLACE, request.requestor, property, request.target, 8, text.size(), text.data());
            response.property = property;
          }
        }

        std::array<char, 32> wire {};
        static_assert(sizeof(response) <= wire.size());
        std::memcpy(wire.data(), &response, sizeof(response));
        xcb_send_event(display.get(), false, request.requestor, XCB_EVENT_MASK_NO_EVENT, wire.data());
        xcb_flush(display.get());
      }

      /** @brief Process selection requests and ownership changes queued by XCB. */
      void drain_events() {
        while (const reply_t<xcb_generic_event_t> event {xcb_poll_for_event(display.get()), std::free}) {
          const auto type = event->response_type & 0x7f;
          if (tracks_selection() && type == selection_notify_event) {
            ++generation;
          } else if (type == XCB_SELECTION_REQUEST) {
            reply(*reinterpret_cast<xcb_selection_request_event_t *>(event.get()));
          } else if (type == XCB_SELECTION_CLEAR && !owns_selection()) {
            text.clear();
          }
        }
      }

      /** @brief Round trip with X11 before consuming queued selection changes. */
      std::optional<std::uint64_t> read_generation() {
        if (!tracks_selection()) {
          return std::nullopt;
        }
        const auto request = xcb_get_selection_owner(display.get(), selection);
        const reply_t<xcb_get_selection_owner_reply_t> owner {xcb_get_selection_owner_reply(display.get(), request, nullptr), std::free};
        if (!owner) {
          return std::nullopt;
        }
        drain_events();
        return generation;
      }

      /**
       * @brief Serve requests until shutdown or the X connection closes.
       * @param stop Signal to stop serving the selection.
       */
      void run(std::stop_token stop) {
        pollfd events {.fd = xcb_get_file_descriptor(display.get()), .events = POLLIN, .revents = 0};
        while (!stop.stop_requested()) {
          {
            std::lock_guard lock {mutex};
            drain_events();
          }
          if ((poll(&events, 1, 100) < 0 && errno != EINTR) || (events.revents & (POLLERR | POLLHUP | POLLNVAL))) {
            return;
          }
        }
      }

      std::unique_ptr<xcb_connection_t, decltype(&xcb_disconnect)> display {nullptr, xcb_disconnect};
      xcb_window_t root {};
      xcb_window_t window {};
      xcb_atom_t selection {};
      xcb_atom_t targets {};
      xcb_atom_t utf8 {};
      xcb_atom_t active_window_atom {};
      std::uint8_t selection_notify_event {};
      std::uint64_t generation {1};
      std::mutex mutex;
      std::string text;
      std::jthread worker;
    };

    /** @brief Share one X11 connection between focus queries and clipboard service. */
    clipboard_t &desktop_clipboard() {
      static clipboard_t clipboard;
      return clipboard;
    }
  }  // namespace

  std::optional<paste_target_t> offer(std::string_view text, std::optional<std::uint64_t> expected_generation) {
    return desktop_clipboard().replace(text, expected_generation);
  }

  std::optional<std::uint64_t> selection_generation() {
    return desktop_clipboard().selection_generation();
  }

  bool tracks_selection() {
    return desktop_clipboard().tracks_selection();
  }

  bool is_active_window(std::uint32_t window) {
    return desktop_clipboard().is_active_window(window);
  }

  bool has_active_window_class(std::string_view application_class) {
    return desktop_clipboard().has_active_window_class(application_class);
  }
}  // namespace platf::x11_clipboard
