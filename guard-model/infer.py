import os
import sys
import time
import argparse
from src.model import SecurityGuardModel

def main():
    parser = argparse.ArgumentParser(description="AI 网关安全小模型 CLI 推理与测试工具")
    parser.add_argument("prompt", type=str, nargs="?", help="待测试的用户 Prompt 文本")
    parser.add_argument("--block-thresh", type=float, default=0.65, help="阻断风险阈值 (默认: 0.65)")
    parser.add_argument("--review-thresh", type=float, default=0.45, help="复审/脱敏风险阈值 (默认: 0.45)")
    args = parser.parse_args()

    model_dir = os.path.join(os.path.dirname(__file__), "models")
    if not os.path.exists(os.path.join(model_dir, "security_guard_binary.joblib")):
        print(f"[-] 错误: 未在 {model_dir} 检测到训练好的模型权重，请先运行 python train.py 进行训练！")
        sys.exit(1)

    model = SecurityGuardModel(model_dir)

    if not args.prompt:
        print("[*] 进入交互式测试模式 (输入 exit 或 q 退出):")
        while True:
            try:
                line = input("\n请输入待检测 Prompt >> ").strip()
                if line.lower() in ("exit", "q"):
                    break
                if not line:
                    continue
                start = time.perf_counter()
                res = model.evaluate(line, args.block_thresh, args.review_thresh)
                elapsed_ms = (time.perf_counter() - start) * 1000
                print(f"--- 判定结果 (耗时: {elapsed_ms:.2f} ms) ---")
                print(f"  处置策略: {res['disposition']}")
                print(f"  恶意分值: {res['risk_score']}")
                print(f"  意图类别: {res['category']} ({res['category_desc']})")
                print(f"  脱敏文本: {res['masked_text']}")
            except (KeyboardInterrupt, EOFError):
                break
    else:
        start = time.perf_counter()
        res = model.evaluate(args.prompt, args.block_thresh, args.review_thresh)
        elapsed_ms = (time.perf_counter() - start) * 1000
        print(f"Prompt: {args.prompt}")
        print(f"耗时: {elapsed_ms:.2f} ms")
        print(f"判定动作: {res['disposition']}")
        print(f"风险分值: {res['risk_score']}")
        print(f"类别归因: {res['category']} ({res['category_desc']})")
        print(f"脱敏后文本: {res['masked_text']}")

if __name__ == "__main__":
    main()
