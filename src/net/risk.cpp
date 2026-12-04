#include "net/risk.hpp"

#include <string>

namespace {

using Clock = RiskMonitor::Clock;

// drops events that have slid out of the window
void trim(std::deque<Clock::time_point>& events, Clock::time_point now) {
    while (!events.empty() && now - events.front() >= RISK_WINDOW)
        events.pop_front();
}   // trim

} // namespace


bool RiskMonitor::note_attempt(int port, Clock::time_point now,
                               std::string& reason) {
    return note(port, false, now, reason);
}   // note_attempt

bool RiskMonitor::note_failure(int port, Clock::time_point now,
                               std::string& reason) {
    return note(port, true, now, reason);
}   // note_failure

bool RiskMonitor::note(int port, bool failure, Clock::time_point now,
                       std::string& reason) {

    std::lock_guard<std::mutex> lock(mutex_);
    Window& w = ports_[port];
    auto& events = failure ? w.failures : w.attempts;
    events.push_back(now);
    trim(events, now);

    size_t limit = failure ? RISK_MAX_FAILURES : RISK_MAX_ATTEMPTS;
    if (events.size() <= limit) return false;

    // over the limit, but one move per cooldown; keep counting meanwhile, so
    // a flood that outlasts the cooldown triggers again right after it
    if (moved_ && now - last_move_ < RISK_COOLDOWN) return false;

    auto secs = std::chrono::duration_cast<std::chrono::seconds>(RISK_WINDOW);
    reason = std::to_string(events.size()) +
             (failure ? " failures" : " attempts") + " in " +
             std::to_string(secs.count()) + " s on port " +
             std::to_string(port);

    // the trigger starts the cooldown itself, so two threads reporting at
    // once can't both fire; the window starts over for the next round
    moved_ = true;
    last_move_ = now;
    w.attempts.clear();
    w.failures.clear();
    return true;
}   // note

void RiskMonitor::note_move(Clock::time_point now) {
    std::lock_guard<std::mutex> lock(mutex_);
    moved_ = true;
    last_move_ = now;
}   // note_move

void RiskMonitor::forget(int port) {
    std::lock_guard<std::mutex> lock(mutex_);
    ports_.erase(port);
}   // forget

size_t RiskMonitor::attempts(int port, Clock::time_point now) {
    std::lock_guard<std::mutex> lock(mutex_);
    Window& w = ports_[port];
    trim(w.attempts, now);
    return w.attempts.size();
}   // attempts

size_t RiskMonitor::failures(int port, Clock::time_point now) {
    std::lock_guard<std::mutex> lock(mutex_);
    Window& w = ports_[port];
    trim(w.failures, now);
    return w.failures.size();
}   // failures
