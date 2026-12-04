#pragma once

#include <chrono>
#include <cstddef>
#include <deque>
#include <map>
#include <mutex>
#include <string>

/**
 * @brief risk-responsive moving (step 8): decides when activity at an
 *        exposed endpoint is unusual enough to move away from it
 *
 * for each local port it watches (the listener, and the port the chat runs
 * on), a sliding window of RISK_WINDOW keeps two counts:
 *   - attempts: connections accepted on the port
 *   - failures: handshakes that failed or timed out there, and records on
 *               the chat that failed their tag or freshness check
 *
 * crossing either limit (more than RISK_MAX_ATTEMPTS attempts or more than
 * RISK_MAX_FAILURES failures in the window) is a trigger. after a trigger
 * nothing fires again for RISK_COOLDOWN, so a sustained flood causes one
 * move every 30 s at most rather than a move per connection; the move
 * itself (or the cooldown) is what limits the cost of the defense.
 *
 * normal use (a login, a chat setup, a few chat messages) stays far below
 * both limits. every call takes `now` so tests can run on a fake clock.
 * thread safe: the listener and chat reader threads both report here.
 */

constexpr auto   RISK_WINDOW       = std::chrono::seconds(10);
constexpr size_t RISK_MAX_ATTEMPTS = 10;    // trigger at 11+ in the window
constexpr size_t RISK_MAX_FAILURES = 5;     // trigger at 6+ in the window
constexpr auto   RISK_COOLDOWN     = std::chrono::seconds(30);

class RiskMonitor {
    public:
        using Clock = std::chrono::steady_clock;

        /**
         * @brief counts one connection attempt on @p port
         * @param reason set to e.g. "11 attempts in 10 s on port 6001" when
         *               this call is a trigger
         * @return true if the caller should move now
         */
        bool note_attempt(int port, Clock::time_point now, std::string& reason);

        /// @brief counts one failed handshake or rejected record on
        ///        @p port; same return as note_attempt()
        bool note_failure(int port, Clock::time_point now, std::string& reason);

        /**
         * @brief records that a move happened for another reason (the
         *        schedule, the user, or the partner moving)
         *
         * starts the cooldown, so a scheduled move and a risk move can't
         * land back to back.
         */
        void note_move(Clock::time_point now);

        /// @brief drops @p port's counts, e.g. once it is no longer used
        void forget(int port);

        /// @brief attempts / failures currently in @p port's window
        size_t attempts(int port, Clock::time_point now);
        size_t failures(int port, Clock::time_point now);

    private:
        struct Window {
            std::deque<Clock::time_point> attempts;
            std::deque<Clock::time_point> failures;
        };

        std::mutex mutex_;                  // guards everything below
        std::map<int, Window> ports_;
        bool moved_ = false;                // false until the first move
        Clock::time_point last_move_{};     // start of the current cooldown

        bool note(int port, bool failure, Clock::time_point now,
                  std::string& reason);
};
