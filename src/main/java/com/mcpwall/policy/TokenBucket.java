package com.mcpwall.policy;

import java.util.concurrent.atomic.AtomicReference;

final class TokenBucket {
    private static final long CREDITS_PER_TOKEN = 1_000;

    private record State(long credits, long timestampMillis) {}

    private final AtomicReference<State> state;
    private final long capacity;
    private final long refillPerSecond;

    TokenBucket(int capacity, int refillPerSecond) {
        this.capacity = capacity * CREDITS_PER_TOKEN;
        this.refillPerSecond = refillPerSecond;
        this.state = new AtomicReference<>(new State(this.capacity, 0));
    }

    boolean tryConsume(long timestampMillis) {
        while (true) {
            State current = state.get();
            long now = Math.max(current.timestampMillis(), timestampMillis);
            long elapsedMillis = Math.min(now - current.timestampMillis(), capacity);
            long credits = Math.min(capacity, current.credits() + elapsedMillis * refillPerSecond);
            boolean allowed = credits >= CREDITS_PER_TOKEN;
            long remaining = allowed ? credits - CREDITS_PER_TOKEN : credits;
            if (state.compareAndSet(current, new State(remaining, now))) {
                return allowed;
            }
        }
    }
}
