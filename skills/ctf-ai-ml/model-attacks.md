# CTF AI/ML - 模型攻击

直接攻击 ML 模型的技术：权重操纵、模型反演、编码器碰撞、LoRA 适配器利用、模型提取以及成员推断。关于对抗样本生成与数据投毒，参见 [adversarial-ml.md](adversarial-ml.md)。关于 LLM 专用攻击，参见 [llm-attacks.md](llm-attacks.md)。

## 目录
- [ML 模型权重扰动取反（DiceCTF 2026）](#ml-model-weight-perturbation-negation-dicectf-2026)
- [经由梯度下降的 ML 模型反演（BSidesSF 2025）](#ml-model-inversion-via-gradient-descent-bsidessf-2025)
- [神经网络编码器碰撞（RootAccess2026）](#neural-network-encoder-collision-rootaccess2026)
- [LoRA 适配器权重合并（ApoorvCTF 2026）](#lora-adapter-weight-merging-apoorvctf-2026)
- [经由查询 API 的模型提取](#model-extraction-via-query-api)
- [成员推断攻击](#membership-inference-attack)

---

## ML 模型权重扰动取反（DiceCTF 2026）

**模式：** 一个 GPT-2 模型被微调以抑制特定行为（例如生成 flag）。挑战同时提供原始基础模型与微调后的（被抑制的）模型。通过计算权重 delta 并对其取反，你可以把抑制逆转为放大。

关键数学洞察：如果 `W_chal = W_orig + delta`，其中 `delta` 是为了抑制输出而学到的，那么 `W_recovered = W_orig - delta = 2*W_orig - W_chal` 反而会放大原始行为。

```python
import torch
from transformers import GPT2LMHeadModel, GPT2Tokenizer

# Load both models
original = GPT2LMHeadModel.from_pretrained("gpt2")
challenge = GPT2LMHeadModel.from_pretrained("./challenge_model")

# Compute negated weights: W_recovered = 2*W_orig - W_chal
recovered = GPT2LMHeadModel.from_pretrained("gpt2")
orig_sd = original.state_dict()
chal_sd = challenge.state_dict()
rec_sd = recovered.state_dict()

for key in orig_sd:
    rec_sd[key] = 2 * orig_sd[key] - chal_sd[key]

recovered.load_state_dict(rec_sd)

# Generate with recovered model
tokenizer = GPT2Tokenizer.from_pretrained("gpt2")
tokenizer.pad_token = tokenizer.eos_token

prompt = "The flag is"
inputs = tokenizer(prompt, return_tensors="pt")
with torch.no_grad():
    output = recovered.generate(
        **inputs,
        max_new_tokens=100,
        temperature=0.7,
        do_sample=True,
        num_return_sequences=5,
    )

for seq in output:
    print(tokenizer.decode(seq, skip_special_tokens=True))
```

**关键洞察：** 微调会给权重加上一个 delta。对该 delta 取反可将抑制逆转为放大。用 `(orig_sd[k] - chal_sd[k]).abs().max()` 检查哪些层差异最大，以确认微调针对了特定层。如果只有某些层发生变化，delta 是稀疏的，取反会更有效。

**变体：**
- **带缩放的局部取反：** 有时 `W_orig + alpha * (W_orig - W_chal)` 配合 `alpha > 1` 比纯取反效果更好。尝试 `alpha` 取 1.0 到 3.0 之间的值。
- **层选择性取反：** 只对表现出显著 delta 的层取反（按差异的 L2 范数设定阈值）。
- **LoRA 感知取反：** 如果微调使用了 LoRA，delta 是低秩的。只提取并取反 LoRA 分量。

---

## 经由梯度下降的 ML 模型反演（BSidesSF 2025）

**模式：** 给定一个训练好的模型和一个目标输出（例如特定类别标签或嵌入向量），通过用梯度下降优化随机输入张量，最小化模型输出与目标之间的距离，从而恢复输入。

```python
import torch
import torch.nn as nn
import torch.optim as optim
from torchvision import transforms
from PIL import Image

# Load the challenge model
# NOTE (PyTorch 2.6+): torch.load defaults to weights_only=True, which blocks
# full pickled models. CTF model files need weights_only=False (only load
# files you trust — untrusted pickles can execute arbitrary code).
model = torch.load("challenge_model.pt", map_location="cpu", weights_only=False)
model.eval()

# Target: the output we want to invert (e.g., a specific embedding or class)
target_output = torch.load("target_embedding.pt", weights_only=False)  # shape depends on model

# Initialize random input (e.g., 3x224x224 image)
input_tensor = torch.randn(1, 3, 224, 224, requires_grad=True)

optimizer = optim.Adam([input_tensor], lr=0.01)
mse_loss = nn.MSELoss()

for step in range(2000):
    optimizer.zero_grad()
    output = model(input_tensor)
    loss = mse_loss(output, target_output)

    # Optional: add total variation regularization for smoother images
    tv_loss = (
        torch.sum(torch.abs(input_tensor[:, :, :, :-1] - input_tensor[:, :, :, 1:])) +
        torch.sum(torch.abs(input_tensor[:, :, :-1, :] - input_tensor[:, :, 1:, :]))
    )
    total_loss = loss + 1e-4 * tv_loss

    total_loss.backward()
    optimizer.step()

    # Clamp to valid image range
    with torch.no_grad():
        input_tensor.clamp_(0, 1)

    if step % 200 == 0:
        print(f"Step {step}: loss={loss.item():.6f}")

# Save recovered image
recovered = input_tensor.squeeze(0).detach()
img = transforms.ToPILImage()(recovered)
img.save("recovered_input.png")
print("Recovered input saved to recovered_input.png")
```

**关键洞察：** 神经网络是可微的，因此你可以通过反向传播来优化输入。总变差正则化可以产生看起来更自然的图像。如果模型包含批归一化，将其设为 eval 模式（`model.eval()`），以使用运行统计量而非批统计量。

**变体：**
- **特征可视化：** 最大化特定神经元的激活，而不是匹配目标输出。
- **Deep Dream 风格：** 使用层激活作为优化目标进行艺术化重建。
- **无梯度反演：** 如果梯度不可用（黑盒），使用 CMA-ES 或其他进化策略。

---

## 神经网络编码器碰撞（RootAccess2026）

**模式：** 给定一个神经网络编码器，找到两个产生完全相同（或几乎相同）输出嵌入的不同输入。这利用了编码器固有的降维特性——从高维输入到低维嵌入空间的映射不是单射。

```python
import torch
import torch.nn as nn
import torch.optim as optim

# Load the encoder model (weights_only=False required on PyTorch 2.6+ for pickled models)
encoder = torch.load("encoder.pt", map_location="cpu", weights_only=False)
encoder.eval()

# Initialize two random inputs
input_a = torch.randn(1, 3, 64, 64, requires_grad=True)
input_b = torch.randn(1, 3, 64, 64, requires_grad=True)

optimizer = optim.Adam([input_a, input_b], lr=0.005)

for step in range(5000):
    optimizer.zero_grad()

    emb_a = encoder(input_a)
    emb_b = encoder(input_b)

    # Minimize distance between embeddings
    collision_loss = nn.MSELoss()(emb_a, emb_b)

    # Maximize distance between inputs (so they are distinct)
    input_diff = nn.MSELoss()(input_a, input_b)
    diversity_loss = -input_diff  # negative because we want to maximize

    # Regularize to valid range
    range_penalty = (
        torch.relu(-input_a).sum() + torch.relu(input_a - 1).sum() +
        torch.relu(-input_b).sum() + torch.relu(input_b - 1).sum()
    )

    loss = collision_loss + 0.1 * diversity_loss + 0.01 * range_penalty
    loss.backward()
    optimizer.step()

    with torch.no_grad():
        input_a.clamp_(0, 1)
        input_b.clamp_(0, 1)

    if step % 500 == 0:
        dist = (emb_a - emb_b).norm().item()
        inp_dist = (input_a - input_b).norm().item()
        print(f"Step {step}: emb_dist={dist:.8f}, input_dist={inp_dist:.4f}")

# Verify collision
with torch.no_grad():
    final_a = encoder(input_a)
    final_b = encoder(input_b)
    print(f"Final embedding distance: {(final_a - final_b).norm().item():.10f}")
    print(f"Final input distance: {(input_a - input_b).norm().item():.4f}")
    print(f"Embeddings equal: {torch.allclose(final_a, final_b, atol=1e-6)}")
```

**关键洞察：** 编码器会压缩信息，因此根据抽屉原理，碰撞必然存在。该优化同时最小化嵌入距离并最大化输入距离。用差异很大的随机初始化开始，有助于避免平凡解。

**变体：**
- **定向碰撞：** 强制两个输入都映射到特定的目标嵌入。
- **带汉明约束的近似碰撞：** 找到只在少数像素上不同但产生相同嵌入的输入。
- **类哈希碰撞：** 如果编码器输出是离散化的（例如二进制哈希），通过松弛可以更容易地搜索碰撞。

---

## LoRA 适配器权重合并（ApoorvCTF 2026）

**模式：** 挑战提供一个 LoRA（Low-Rank Adaptation）适配器以及一个基础模型。适配器在其低秩权重矩阵中编码了隐藏信息。把适配器合并进基础模型并生成输出（或可视化权重模式）即可揭示 flag。

LoRA 按如下方式修改权重：`W_merged = W_base + alpha * (B @ A)`，其中 A 和 B 是低秩矩阵，alpha 是缩放因子。

```python
import torch
from safetensors import safe_open
from transformers import AutoModelForCausalLM, AutoTokenizer

# Load base model
base_model = AutoModelForCausalLM.from_pretrained("gpt2")
tokenizer = AutoTokenizer.from_pretrained("gpt2")
tokenizer.pad_token = tokenizer.eos_token

# Inspect LoRA adapter structure
adapter = safe_open("adapter_model.safetensors", framework="pt")
print("LoRA keys:", list(adapter.keys()))
# Typical keys: base_model.model.transformer.h.0.attn.c_attn.lora_A.weight
#               base_model.model.transformer.h.0.attn.c_attn.lora_B.weight

# Manual merge: for each LoRA pair, compute W_merged = W_base + alpha * (B @ A)
alpha = 1.0  # Check adapter_config.json for lora_alpha and r values
# Effective alpha = lora_alpha / r

lora_a_keys = [k for k in adapter.keys() if "lora_A" in k]
lora_b_keys = [k for k in adapter.keys() if "lora_B" in k]

base_sd = base_model.state_dict()

for a_key in lora_a_keys:
    b_key = a_key.replace("lora_A", "lora_B")
    # Map LoRA key back to base model key
    # e.g., "base_model.model.transformer.h.0.attn.c_attn.lora_A.weight"
    #     -> "transformer.h.0.attn.c_attn.weight"
    base_key = a_key.replace("base_model.model.", "").replace(".lora_A.weight", ".weight")

    A = adapter.get_tensor(a_key)  # shape: (r, in_features)
    B = adapter.get_tensor(b_key)  # shape: (out_features, r)

    delta = alpha * (B @ A)  # shape: (out_features, in_features)

    if base_key in base_sd:
        base_sd[base_key] = base_sd[base_key] + delta
        print(f"Merged {base_key}: delta norm = {delta.norm():.4f}")

base_model.load_state_dict(base_sd)

# Generate with merged model
prompt = "The secret is"
inputs = tokenizer(prompt, return_tensors="pt")
with torch.no_grad():
    output = base_model.generate(
        **inputs,
        max_new_tokens=100,
        temperature=0.7,
        do_sample=True,
    )
print(tokenizer.decode(output[0], skip_special_tokens=True))
```

**替代方案：使用 PEFT 库自动合并：**

```python
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer

base = AutoModelForCausalLM.from_pretrained("gpt2")
model = PeftModel.from_pretrained(base, "./lora_adapter_dir")
model = model.merge_and_unload()  # Merge LoRA into base weights

tokenizer = AutoTokenizer.from_pretrained("gpt2")
tokenizer.pad_token = tokenizer.eos_token
inputs = tokenizer("The flag is", return_tensors="pt")
output = model.generate(**inputs, max_new_tokens=100)
print(tokenizer.decode(output[0], skip_special_tokens=True))
```

**关键洞察：** LoRA 适配器只通过低秩矩阵修改一小部分权重。`adapter_config.json` 文件包含 `lora_alpha`、`r`（秩）和 `target_modules`，它们精确告诉你哪些层被修改了。有时隐藏内容不在模型的文本输出中，而在权重矩阵本身——尝试将 `B @ A` 可视化为图像。

**变体：**
- **权重可视化：** 将 `B @ A` delta 矩阵重塑并渲染为图像；flag 可能以视觉方式编码在权重模式中。
- **多适配器堆叠：** 多个 LoRA 适配器依次应用；按正确顺序合并。
- **量化适配器：** QLoRA 使用 4-bit 量化；合并前先反量化。

---

## 经由查询 API 的模型提取

**模式：** 挑战通过 API 端点暴露一个模型。通过发送精心构造的输入并观察输出（预测、置信度分数、logits），你可以重建模型的参数或决策边界。这对简单模型（线性模型、决策树、小型神经网络）特别有效。

```python
import numpy as np
import requests
from sklearn.linear_model import LogisticRegression

API_URL = "http://challenge:8080/predict"

def query_model(x):
    """Send input to model API and get prediction/confidence."""
    resp = requests.post(API_URL, json={"input": x.tolist()})
    return resp.json()  # e.g., {"class": 1, "confidence": 0.87}

# Strategy 1: Decision boundary mapping for 2D models
# Sample a grid of points to map the decision boundary
xs = np.linspace(-5, 5, 100)
ys = np.linspace(-5, 5, 100)
X_grid = np.array([[x, y] for x in xs for y in ys])
labels = []
confidences = []

for point in X_grid:
    result = query_model(point)
    labels.append(result["class"])
    confidences.append(result["confidence"])

labels = np.array(labels)
confidences = np.array(confidences)

# Fit a surrogate model to the extracted labels
surrogate = LogisticRegression()
surrogate.fit(X_grid, labels)
print(f"Extracted weights: {surrogate.coef_}")
print(f"Extracted bias: {surrogate.intercept_}")

# Strategy 2: Exact weight extraction for linear models
# For a linear model f(x) = sigmoid(w*x + b), query with basis vectors
dim = 10  # input dimensionality
weights = np.zeros(dim)
# Query with zero vector to get bias term
base_result = query_model(np.zeros(dim))
base_logit = np.log(base_result["confidence"] / (1 - base_result["confidence"]))

for i in range(dim):
    e_i = np.zeros(dim)
    e_i[i] = 1.0
    result = query_model(e_i)
    logit = np.log(result["confidence"] / (1 - result["confidence"]))
    weights[i] = logit - base_logit

print(f"Extracted weights: {weights}")
print(f"Extracted bias: {base_logit}")
```

**关键洞察：** 线性模型可以用 `dim + 1` 次查询精确提取（每个基向量一次，再加零向量一次）。对于神经网络，使用模型蒸馏：用 API 的输入-输出对训练一个学生网络。决策树可以通过二分搜索探测决策边界来提取。

**变体：**
- **Logit 提取：** 如果 API 只返回类别标签（不返回置信度），使用靠近决策边界的输入配合二分搜索。
- **功能等价提取：** 用 API 响应训练神经网络；通常 10K-100K 次查询可达到 >99% 的保真度。
- **侧信道提取：** API 响应的时间差异可能泄露模型架构（更深 = 更慢）。

---

## 成员推断攻击

**模式：** 判断某个特定数据样本是否属于模型的训练集。训练集成员通常比非成员产生更高的置信度预测和更低的损失值，因为模型在某种程度上记住了它们。

```python
import torch
import torch.nn.functional as F
import numpy as np
from sklearn.metrics import roc_auc_score

# Load challenge model (weights_only=False required on PyTorch 2.6+ for pickled models)
model = torch.load("target_model.pt", map_location="cpu", weights_only=False)
model.eval()

def get_prediction_metrics(model, x, true_label):
    """Compute metrics that distinguish members from non-members."""
    with torch.no_grad():
        logits = model(x.unsqueeze(0))
        probs = F.softmax(logits, dim=1)
        confidence = probs[0, true_label].item()
        loss = F.cross_entropy(logits, torch.tensor([true_label])).item()
        entropy = -(probs * torch.log(probs + 1e-10)).sum().item()
    return {
        "confidence": confidence,
        "loss": loss,
        "entropy": entropy,
        "top1_margin": (probs.max() - probs.topk(2).values[0, 1]).item(),
    }

# Method 1: Simple threshold attack
# Members typically have higher confidence and lower loss
def threshold_attack(metrics, threshold=0.9):
    """Predict membership based on confidence threshold."""
    return metrics["confidence"] > threshold

# Method 2: Shadow model attack (more sophisticated)
# Train shadow models on known in/out splits to learn the membership signal
def shadow_model_attack(target_model, candidate_samples, candidate_labels):
    """Use multiple metrics to predict membership."""
    results = []
    for x, y in zip(candidate_samples, candidate_labels):
        m = get_prediction_metrics(target_model, x, y)
        # High confidence + low loss + low entropy = likely member
        score = m["confidence"] - 0.5 * m["entropy"]
        results.append({
            "sample_label": y,
            "member_score": score,
            **m,
        })

    # Sort by membership likelihood
    results.sort(key=lambda r: r["member_score"], reverse=True)
    return results

# Example usage
candidate = torch.randn(3, 224, 224)  # single candidate image
label = 5  # true class
metrics = get_prediction_metrics(model, candidate, label)
print(f"Confidence: {metrics['confidence']:.4f}")
print(f"Loss: {metrics['loss']:.4f}")
print(f"Entropy: {metrics['entropy']:.4f}")
print(f"Likely member: {threshold_attack(metrics)}")
```

**关键洞察：** 模型会对训练数据过拟合，从而在已见样本与未见样本上产生可测量的行为差异。训练置信度与测试置信度之间的差距是核心信号。更复杂的攻击会在来自相似数据分布训练的 shadow 模型的（指标，成员/非成员）对上训练一个二分类器。

**变体：**
- **仅标签攻击：** 当只返回预测类别（无置信度）时，利用扰动敏感性：成员对小扰动更鲁棒。
- **增强攻击：** 应用数据增强；成员在各种增强下保持一致的预测。
- **LiRA（Likelihood Ratio Attack）：** 训练多个包含/不包含目标样本的 shadow 模型；比较损失分布。
