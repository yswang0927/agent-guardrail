# AI Gateway 安全小模型与复测套件

本工程是专为 Spring Boot AI Gateway 设计的高性能轻量级安全护栏小模型，用于网关前置拦截（Pre-Filter）与流式后置脱敏（Post-Filter），具备毫秒级判定（<3ms）与高吞吐并发能力。

## 一、 目录结构
- data/train_dataset.json: 训练集（包含多分类安全意图标签与业务样本）
- data/test_adversarial.json: 专项测试集
- models/: 导出的特征向量与模型权重 (.joblib)
- src/model.py: 双层判定与特征提取封装
- src/pii_masker.py: 敏感数据（身份证/手机号/银行卡/密钥）规则脱敏
- train.py: 一键训练脚本
- infer.py: 离线推理测试脚本
- eval_benchmark.py: 自动化评测基准与压测脚本
- server.py: FastAPI REST 接口微服务

## 二、 快速复测
1. 安装依赖: pip install -r requirements.txt
2. 执行基准评测: python eval_benchmark.py
3. 启动 HTTP 服务: python server.py (POST /v1/security/evaluate)
