#include "net/risk.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <string>

namespace {

using Clock = RiskMonitor::Clock;
using std::chrono::milliseconds;
using std::chrono::seconds;

const Clock::time_point T0 = Clock::time_point() + seconds(1000);

} // namespace


// a login plus a chat setup is a couple of attempts: never a trigger
TEST(RiskMonitor, NormalUseNeverTriggers) {
    RiskMonitor risk;
    std::string reason;
    for (int i = 0; i < 3; ++i)
        EXPECT_FALSE(risk.note_attempt(6001, T0 + seconds(i), reason));
    EXPECT_FALSE(risk.note_failure(6001, T0 + seconds(4), reason));
}

TEST(RiskMonitor, AttemptFloodTriggersOnce) {
    RiskMonitor risk;
    std::string reason;
    int triggers = 0;
    for (int i = 0; i < 40; ++i)
        if (risk.note_attempt(6001, T0 + milliseconds(100 * i), reason))
            ++triggers;
    EXPECT_EQ(triggers, 1);     // the cooldown holds back the rest
    EXPECT_EQ(reason, "11 attempts in 10 s on port 6001");
}

TEST(RiskMonitor, FailuresHaveTheLowerLimit) {
    RiskMonitor risk;
    std::string reason;
    for (int i = 0; i < 5; ++i)
        EXPECT_FALSE(risk.note_failure(6002, T0 + seconds(i), reason));
    EXPECT_TRUE(risk.note_failure(6002, T0 + seconds(5), reason));
    EXPECT_EQ(reason, "6 failures in 10 s on port 6002");
}

// the same number of events spread wider than the window is fine
TEST(RiskMonitor, OldEventsSlideOut) {
    RiskMonitor risk;
    std::string reason;
    for (int i = 0; i < 30; ++i)
        EXPECT_FALSE(risk.note_attempt(6001, T0 + seconds(i), reason));
    EXPECT_EQ(risk.attempts(6001, T0 + seconds(29)), 10u);
}

TEST(RiskMonitor, PortsCountedSeparately) {
    RiskMonitor risk;
    std::string reason;
    for (int i = 0; i < 10; ++i) {
        EXPECT_FALSE(risk.note_attempt(6001, T0, reason));
        EXPECT_FALSE(risk.note_attempt(6002, T0, reason));
    }
    EXPECT_TRUE(risk.note_attempt(6002, T0, reason));
    EXPECT_EQ(risk.attempts(6001, T0), 10u);
}

// a flood that outlasts the cooldown triggers again right after it
TEST(RiskMonitor, TriggersAgainAfterCooldown) {
    RiskMonitor risk;
    std::string reason;
    int triggers = 0;
    for (int i = 0; i < 350; ++i)       // 35 s at 10 per second
        if (risk.note_attempt(6001, T0 + milliseconds(100 * i), reason))
            ++triggers;
    EXPECT_EQ(triggers, 2);
}

// a scheduled move just now counts toward the cooldown
TEST(RiskMonitor, OtherMovesStartCooldown) {
    RiskMonitor risk;
    std::string reason;
    risk.note_move(T0);
    for (int i = 0; i < 20; ++i)
        EXPECT_FALSE(risk.note_attempt(6001, T0 + milliseconds(10 * i), reason));

    // once the cooldown is over, a fresh burst fires
    bool fired = false;
    for (int i = 0; i < 11 && !fired; ++i)
        fired = risk.note_attempt(6001, T0 + seconds(31) + milliseconds(i), reason);
    EXPECT_TRUE(fired);
}
