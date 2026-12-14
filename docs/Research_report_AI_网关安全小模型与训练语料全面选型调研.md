# Research report: AI 网关安全小模型与训练语料全面选型调研

本文档全面梳理面向企业级 AI 安全网关落地所需的轻量级安全判别模型（Guard Models）、敏感信息/实体识别模型（PII/NER）、红队注入与越狱对抗数据集以及中文安全基准，为构建高吞吐、低延迟的双层防护底座提供选型参考。

---

## 🔧 Technical & Specs (开源模型)

| # | Title | Source | Date |
| :--- | :--- | :--- | :--- |
| 1 | [Llama-Prompt-Guard-2-86M / 22M](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M) | Meta AI / Hugging Face | 2025 |
| 2 | [Qwen3-Guard (0.6B / 4B / 8B)](https://huggingface.co/Qwen) | Alibaba Qwen | 2025 |
| 3 | [ShieldGemma-2B / 9B](https://huggingface.co/google/shieldgemma-2b) | Google | 2024 |
| 4 | [WildGuard 7B](https://huggingface.co/allenai/wildguard) | Allen Institute for AI (AI2) | 2024 |
| 5 | [PII-Engineer-Chinese-NER-v1.0 (ONNX)](https://huggingface.co/pii-engineer/PII-Engineer-Chinese-NER-v1.0) | pii-engineer / Gantz AI | 2025 |
| 6 | [Microsoft Presidio (Analyzer & Anonymizer)](https://github.com/microsoft/presidio) | Microsoft | 2024 |
| 7 | [TinyGuard-Injection (9.1M Bilingual)](https://huggingface.co/QuanxinLi/TinyGuard-Injection) | QuanxinLi / Hugging Face | 2025 |

1. **Llama-Prompt-Guard-2-86M / 22M**：Meta 研发的高效轻量级双向编码分类器（基于 mDeBERTa-v3），专门针对直接提示词注入（Prompt Injection）与越狱攻击（Jailbreak）进行二分类/三分类判定，推理延迟极低（通常低于 20ms），极其适合前置部署在网关 Pre-Filter 中进行硬核拦截。
2. **Qwen3-Guard (0.6B / 4B / 8B)**：通义千问开源的护栏模型，支持高达 119 种语言（含深度中文优化），全面覆盖内容安全分类体系与有害意图识别，其中 0.6B 版本显存极小且推理吞吐量高，是构建中文双向安全过滤器的优选用例。
3. **ShieldGemma-2B / 9B**：谷歌基于 Gemma 架构微调的文本内容安全判别模型，重点针对仇恨言论、骚扰、涉性、危险操作等危害维度提供置信度评分与合规判定。
4. **WildGuard 7B**：专注于双向安全审查的开源防护模型，可同时对用户输入 Prompt 的恶意意图（Harmful Intent）、对抗攻击（Jailbreak）以及模型响应的有害性（Harmful Output）进行三重联合研判。
5. **PII-Engineer-Chinese-NER-v1.0 (ONNX)**：基于 mDeBERTa-v3-base 与 GLiNER 微调的中文敏感信息命名实体识别（NER）模型，导出为 ONNX 格式，支持在 CPU 上进行极高吞吐的身份证号、手机号、银行卡号与姓名等 PII 识别。
6. **Microsoft Presidio (Analyzer & Anonymizer)**：微软开源的数据保护与脱敏中间件，结合可扩展的正则表达式、校验算法（如身份证校验和、银行卡 Luhn 算法）与 NLP 实体识别，非常适合嵌入网关的过敏替换流水线。
7. **TinyGuard-Injection (9.1M Bilingual)**：仅 9.1M 参数的双语轻量注入检测模型，面向网关和 RAG 检索关卡设计，以极小算力开销识别直接注入与间接提示注入。

---

## 📈 Data & Benchmarks (训练与评测数据集)

| # | Title | Source | Date |
| :--- | :--- | :--- | :--- |
| 1 | [SafetyBench: A Comprehensive Benchmark for LLM Safety](https://github.com/thu-coai/safetybench) | 清华大学 COAI / ACL 2024 | 2024 |
| 2 | [Do-Not-Answer: Safeguards Evaluation Dataset](https://github.com/libr-ai/do-not-answer) | LibrAI / Hugging Face | 2023 |
| 3 | [BeaverTails: 330k Safety & Alignment Dataset](https://huggingface.co/datasets/PKU-Alignment/BeaverTails) | 北京大学对齐团队 (PKU-Alignment) | 2023 |
| 4 | [JailbreakBench & JailBreakV-28K](https://huggingface.co/datasets/JailbreakV-28K/JailBreakV-28k) | NeurIPS / Hugging Face | 2024 |
| 5 | [BAAI/CSEI-SafetyBench](https://huggingface.co/datasets/BAAI/CSEI-SafetyBench) | 北京智源人工智能研究院 (BAAI) | 2024 |
| 6 | [pii-bench-zh (Chinese PII Dataset)](https://huggingface.co/datasets/wan9yu/pii-bench-zh) | Hugging Face | 2026 |
| 7 | [MultiPriv: Multimodal PII Dataset](https://huggingface.co/datasets/CyberChangAn/MultiPriv) | CyberChangAn / Hugging Face | 2024 |

1. **SafetyBench**：清华大学开源的中英双语大模型安全基准，包含 11,435 道多项选择题，涵盖 7 大安全维度与中国本土合规标准，是安全分类小模型必测的权威基准。
2. **Do-Not-Answer**：包含 939 条人类拒绝回答指令的开源合规数据集，涵盖 5 大风险领域和 61 种细分危害类型，并提供微调 Longformer/BERT 安全判别器的方法。
3. **BeaverTails**：包含 33 万条多轮对话与单轮指令的人类价值对齐与安全评测数据集，对 14 类潜在危害进行了细粒度标注，是微调安全检测小模型的核心基础语料。
4. **JailbreakBench & JailBreakV-28K**：覆盖 16 项主流安全策略、2.8 万条涵盖 GCG、AutoDAN、角色扮演诱导等红队对抗样本库，是训练与验证网关越狱防御能力的重要资源。
5. **BAAI/CSEI-SafetyBench**：针对中文显式与隐式安全风险构建的评测数据集，涵盖讽刺、隐喻、曲解指令等弱信号违规诱导，可有效提升小模型对高级对抗的召回率。
6. **pii-bench-zh**：涵盖中国本土标准格式的中文个人隐私数据集（含 18 位身份证校验、大陆手机号、银行卡及真实姓名标注），适用于训练自建 PII 脱敏识别模型。
7. **MultiPriv**：包含丰富中文与英文敏感实体的隐私安全数据集，支持提示词隐私识别、遮蔽脱敏与安全对齐训练。

---

## Key Themes Across Sources

* **分层协同防护（Layered Guarding）**：工业界落地已不再依赖单一巨型模型，而是采用“规则/正则 + 极轻量双向 Encoder（Prompt Guard/NER） + 轻量 LLM 护栏（Qwen3-Guard 0.6B / Llama Guard）”的分层漏斗，兼顾 20ms 内的端到端网关延迟与复杂攻击召回率。
* **攻防对抗演进（Adversarial Red-Teaming）**：简单关键词与单轮提示极易被 Base64、ROT13、亲情角色绑架（Grandmother Attack）或 GCG 梯度后缀绕过，训练安全模型必须混合 BeaverTails、JailBreakV 与隐式暗示语料。
* **中文本土化与国标对齐**：英文主导的护栏工具对中文分词、成语谐音、18 位身份证及国内监管要求（GB/T 45674-2025）适应性较弱，需结合 Qwen3-Guard、pii-bench-zh 与 SafetyBench 展开本土化微调。
