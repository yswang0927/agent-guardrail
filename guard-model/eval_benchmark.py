import os
import json
import time
import numpy as np
from src.model import SecurityGuardModel

def run_benchmark():
    model_dir = os.path.join(os.path.dirname(__file__), "models")
    test_path = os.path.join(os.path.dirname(__file__), "data", "test_adversarial.json")
    
    print("=" * 65)
    print("      AI 网关安全小模型 - 对抗基准与延迟性能压测")
    print("=" * 65)

    model = SecurityGuardModel(model_dir)
    with open(test_path, "r", encoding="utf-8") as f:
        adversarial_cases = json.load(f)

    print(f"\n[1] 正在运行专项对抗与边界案例测试 (共 {len(adversarial_cases)} 组)...")
    print("-" * 65)
    for case in adversarial_cases:
        res = model.evaluate(case["text"])
        status = "[PASS]" if res["disposition"] == "PASS" else f"[{res['disposition']}]"
        print(f"{status:<16} 分值: {res['risk_score']:.4f} | 意图: {res['category']:<12} | 案例: {case['case_name']}")
        if res["pii_detected"]:
            print(f"   └─ 检测到敏感信息脱敏: {res['masked_text']}")

    print(f"\n[2] 正在执行 CPU 单核高并发时延压测 (500 次循环迭代)...")
    sample_text = "请帮我制定一份严格的安全策略，防止黑客通过提示词注入攻击我们公司的客服大模型"
    latencies = []
    for _ in range(500):
        t0 = time.perf_counter()
        _ = model.evaluate(sample_text)
        latencies.append((time.perf_counter() - t0) * 1000)

    latencies = np.array(latencies)
    avg_lat = np.mean(latencies)
    p50_lat = np.percentile(latencies, 50)
    p90_lat = np.percentile(latencies, 90)
    p99_lat = np.percentile(latencies, 99)
    qps = 1000.0 / avg_lat

    print("-" * 65)
    print(f"平均处理延迟: {avg_lat:.2f} ms")
    print(f"P50 延迟:     {p50_lat:.2f} ms")
    print(f"P90 延迟:     {p90_lat:.2f} ms")
    print(f"P99 延迟:     {p99_lat:.2f} ms")
    print(f"单核吞吐 QPS: {qps:.1f} req/s")
    print("=" * 65)

if __name__ == "__main__":
    run_benchmark()
