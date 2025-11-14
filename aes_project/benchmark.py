# benchmark.py
import os
import sys
import time
import statistics as stats

# Ensure src is importable when running from project root
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), 'src')))

import aes_gcm as ag  # Import AES-GCM encryption module

# Test configurations
SIZES = [1024, 10 * 1024, 100 * 1024, 1024 * 1024]  # 1KB, 10KB, 100KB, 1MB
RUNS = 30
PASSWORD = "benchmark-password"


def bench_once(size: int):
    """Perform one encryption/decryption benchmark cycle for a given size."""
    data = os.urandom(size)  # Generate random bytes as input data

    # Measure encryption time
    t0 = time.perf_counter()
    payload = ag.encrypt_message(data, PASSWORD)
    t1 = time.perf_counter()

    # Measure decryption time
    pt = ag.decrypt_message(payload, PASSWORD)
    t2 = time.perf_counter()

    # Verify correctness
    assert pt == data, "Decrypted data does not match original plaintext."

    # Return (encryption_time, decryption_time)
    return (t1 - t0), (t2 - t1)


def run_bench():
    """Run benchmark for multiple payload sizes and print average timings."""
    results = {}

    for sz in SIZES:
        enc_times = []
        dec_times = []

        # Perform multiple runs for statistical accuracy
        for _ in range(RUNS):
            et, dt = bench_once(sz)
            enc_times.append(et)
            dec_times.append(dt)

        # Store average and standard deviation for each size
        results[sz] = (
            stats.mean(enc_times), stats.pstdev(enc_times),
            stats.mean(dec_times), stats.pstdev(dec_times),
        )

    # Print results table
    print("\nAES-GCM Performance Benchmark Results\n")
    print("| Payload Size | Avg Encrypt Time | StdEnc | Avg Decrypt Time | StdDec |")
    print("|-------------:|------------------:|-------:|------------------:|-------:|")

    for sz in SIZES:
        mean_e, std_e, mean_d, std_d = results[sz]
        print(f"| {sz // 1024:>4} KB | {mean_e:.6f}s | {std_e:.6f} | {mean_d:.6f}s | {std_d:.6f} |")

    print("\nBenchmark completed successfully.\n")


if __name__ == "__main__":
    run_bench()
