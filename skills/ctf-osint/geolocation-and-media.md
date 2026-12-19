# 地理定位与媒体分析

## 目录

- [图像分析](#image-analysis)
- [反向图像搜索](#reverse-image-search)
- [地理定位技术](#geolocation-techniques)
- [MGRS（军事网格参考系统）](#mgrs-military-grid-reference-system)
- [Google Plus Codes / 开放位置编码（MidnightCTF 2026）](#google-plus-codes--open-location-codes-midnightctf-2026)
- [元数据提取](#metadata-extraction)
- [硬件/产品识别](#hardwareproduct-identification)
- [报纸档案与历史研究](#newspaper-archives-and-historical-research)
- [Google Street View 全景匹配（EHAX 2026）](#google-street-view-panorama-matching-ehax-2026)
- [路牌语言与行驶侧分析（EHAX 2026）](#road-sign-language-and-driving-side-analysis-ehax-2026)
- [后苏联建筑与品牌识别（EHAX 2026）](#post-soviet-architecture-and-brand-identification-ehax-2026)
- [IP 地理定位与归属](#ip-geolocation-and-attribution)
- [Google Lens 裁剪区域搜索（UTCTF 2026）](#google-lens-cropped-region-search-utctf-2026)
- [反射与镜像文本识读（UTCTF 2026）](#reflected-and-mirrored-text-reading-utctf-2026)
- [What3Words（W3W）地理定位（UTCTF 2026）](#what3words-w3w-geolocation-utctf-2026)
- [纪念性字母 / Letreiro 识别（UTCTF 2026）](#monumental-letters--letreiro-identification-utctf-2026)
- [Google Maps 众包照片验证（MidnightCTF 2026）](#google-maps-crowd-sourced-photo-verification-midnightctf-2026)
- [Overpass Turbo 空间查询（LAB'OSINT 2025）](#overpass-turbo-spatial-queries-labosint-2025)
- [带密钥编码的音乐主题地标地理定位（BSidesSF 2026）](#music-themed-landmark-geolocation-with-key-encoding-bsidessf-2026)

---

## 图像分析

- Discord 头像：截图并进行反向图像搜索
- 识别图像中的物体（武器、装备）-> 找到角色/阵营
- 没有 EXIF？使用视觉特征（建筑、标志、地标）
- **视觉隐写**：Flag 以微小/低对比度文本隐藏在图像中（不是二进制隐写）
  - 始终以全分辨率查看图像，并检查所有角落/边缘
  - 深色背景上的黑色文字或浅色背景上的白色文字，字号逐渐变小
  - 头像/个人资料图片是常见的藏匿点
- **Twitter 在上传时会剥离 EXIF** —— 不要在 Twitter 提供的图像上浪费时间做隐写
- **Tumblr 在头像中保留的元数据**比帖子图像中更多

## 反向图像搜索

- Google Lens（裁剪到特定区域，最适合识别地标/商店/标志）
- Google Images（最全面）
- TinEye（精确匹配）
- Yandex（对脸部、东欧效果好）
- Baidu Images / `graph.baidu.com`（最适合中国地点 —— 当视觉线索指向中国时使用：蓝色车牌、简体中文文本、门楼建筑）
- Bing Visual Search

## 地理定位技术

- 铁路道口标志：白底 X 带红色边框 = 加拿大
- 使用基础设施地图：
  - [Open Infrastructure Map](https://openinframap.org) - 电力线
  - [OpenRailwayMap](https://www.openrailwaymap.org/) - 铁路轨道
  - 高压输电线路地图
- 排除法：先按国家缩小范围，再按地区
- 交叉参考多个特征（铁路 + 电力线 + 山脉）
- MGRS 坐标：基于网格的军事系统（例如 "4V FH 246 677"）-> 在线转换

## MGRS（军事网格参考系统）

**模式（On The Grid）：** 类似 "4V FH 246 677" 的编码坐标。

**识别：** 题目标题提到 "grid"，代码格式符合 MGRS 模式。

**转换：** 使用在线 MGRS 转换器 -> 经纬度 -> Google Maps 获取地点名称。

## Google Plus Codes / 开放位置编码（MidnightCTF 2026）

**模式（Chine Zhao）：** Flag 格式要求 Google Plus Code（例如 `H9G2+47X`）而不是坐标或 W3W。Plus Codes 是 Google 对街道地址的开源替代方案。

**格式：** `XXXX+XX`（短/本地）或 `8FVC9G8F+6W`（完整/全球）。字符来自集合 `23456789CFGHJMPQRVWX`。`+` 分隔符始终存在。

**生成 Plus Code：**
1. 在 Google Maps 上找到确切位置
2. 点击地图在精确位置放置图钉
3. Plus Code 会出现在位置详情面板中（例如 `H9G2+47X Handan, Hebei, China`）
4. 或在 Google Maps 搜索栏输入坐标 —— 结果中会显示 Plus Code

**精度：** 标准 Plus Codes 解析到约 14m x 14m 区域（而 W3W 为 3m x 3m）。添加额外字符可提高精度。米级位置变化都可能改变编码。

**关键洞察：** 与 W3W（专有、需要 API 密钥）不同，Plus Codes 免费且内置于 Google Maps。当 flag 格式显示 `{XXXX+XXX}` 时，将其识别为 Plus Code。将 Street View 相机定位到照片拍摄的确切位置，然后从地图图钉读取 Plus Code。

**参考：** https://maps.google.com/pluscodes/

---

## 元数据提取

```bash
exiftool image.jpg           # EXIF data
pdfinfo document.pdf         # PDF metadata
mediainfo video.mp4          # Video metadata
```

## 硬件/产品识别

**模式（Computneter，VuwCTF 2025）：** 电池规格 -> 制造商识别。将规格（电压、容量、外形尺寸）与制造商数据库交叉参考。

## 报纸档案与历史研究

- Scout Life 杂志档案：https://scoutlife.org/wayback/
- Library of Congress：https://www.loc.gov/ （报纸搜索）
- 使用带日期范围的高级搜索

**模式（It's News，VuwCTF 2025）：** 将报纸档案日期搜索与 EXIF GPS 坐标结合，进行针对特定位置的识别。

**工具：** Library of Congress 报纸档案、用于 GPS 坐标查询的 Google Maps。

## Google Street View 全景匹配（EHAX 2026）

**模式（amnothappyanymore）：** 题目图像是 Google Street View 全景的裁剪部分。必须识别确切的全景 ID 和坐标。

**方法：**
1. **提取视觉特征：** 识别有辨识度的地标（道路类型、车辆、集装箱、山形、建筑风格、植被）
2. **缩小区域：** 使用视觉线索识别国家/地区（例如格陵兰景观、特定道路基础设施）
3. **整理候选全景：** 使用 Google Street View 覆盖地图找到已识别区域内的全景
4. **特征匹配：** 将题目图像特征与候选全景比较：
   ```python
   import cv2
   import numpy as np

   # Load challenge image and candidate panorama
   challenge = cv2.imread('challenge.jpg')
   candidate = cv2.imread('panorama.jpg')

   # ORB feature detection and matching
   orb = cv2.ORB_create(nfeatures=5000)
   kp1, des1 = orb.detectAndCompute(challenge, None)
   kp2, des2 = orb.detectAndCompute(candidate, None)

   bf = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=True)
   matches = bf.match(des1, des2)
   score = sum(1 for m in matches if m.distance < 50)
   ```
5. **排序系统：** 使用多种评分方法（全局特征匹配、局部补丁比较、颜色直方图分析）并组合排名
6. **API 提交：** 以要求的格式提交全景 ID 和坐标（例如 `lat/lng/sessionId/nonce`）

**Google Street View API 模式：**
```python
# Street View metadata API (check if coverage exists)
# GET https://maps.googleapis.com/maps/api/streetview/metadata?location=LAT,LNG&key=KEY

# Street View image API
# GET https://maps.googleapis.com/maps/api/streetview?size=640x480&location=LAT,LNG&heading=90&key=KEY

# Panorama ID from page source (parsed from JavaScript):
# Look for panoId in page data structures
```

**关键洞察：**
- 题目图像通常是全景的裁剪 —— 裁剪区域可能不含地平线或天空，使地理定位更困难
- 有辨识度的元素：路面类型、车辆品牌、标牌语言、电线杆、集装箱颜色
- 格陵兰、冰岛、法罗群岛的 Street View 覆盖有限 —— 枚举该区域内所有全景
- 使用多种指标（特征匹配 + 颜色分析 + 补丁比较）的图像相似度排序比任何单一方法更稳健

---

## 路牌语言与行驶侧分析（EHAX 2026）

**模式（date_spot）：** 沿海地点的街景图像。从道路基础设施识别确切坐标。

**系统化方法：**
1. **行驶侧：** 左侧通行 → 右舵国家（日本、英国、澳大利亚等）
2. **标牌语言/文字：** 汉字 → 日本；西里尔字母 → 俄罗斯/独联体；阿拉伯文 → 中东/北非
3. **路牌风格：** 蓝底白字方向标志带路线编号 → 日本高速公路
4. **标牌 OCR：** 从方向标志中提取文本以识别城镇/城市名称和路线编号
5. **路线追踪：** 搜索识别出的路线编号 + 城镇名称以找到道路走廊
6. **地形匹配：** 将海岸线、港口、灯塔、桥梁与卫星视图匹配

**日本基础设施线索：**
- 蓝底白字汉字公路标志 + 路线编号（例如 E59）
- 独特的护栏样式（镀锌钢、波浪形轮廓）
- 沿海道路上的混凝土海堤
- 带白色灯塔结构的小型渔港

**通用国家识别捷径：**
| 特征 | 国家/地区 |
|---------|---------------|
| 汉字 + 蓝色公路标志 | 日本 |
| 西里尔字母 + 宽阔林荫大道 | 俄罗斯/独联体 |
| 白色 X 形交叉口标志 | 加拿大 |
| 黄色菱形警告标志 | 美国/加拿大 |
| 绿色高速公路标志 | 德国 |
| 棕色旅游标志 | 法国 |
| 带红色反光器的护柱 | 荷兰 |

---

## 后苏联建筑与品牌识别（EHAX 2026）

**模式（idinahui）：** 沿海停车场图像。从建筑风格、车辆类型、标牌和本地品牌识别位置。

**识别链：**
1. **建筑：** 粗野主义混凝土建筑 → 后苏联地区
2. **车辆：** 反向图像搜索车辆型号，缩小到俄罗斯/独联体市场车型
3. **文字：** 西里尔字母标牌确认俄语地区
4. **旗帜：** 地方政府旗帜与国家三色旗并列 → 识别具体联邦主体
5. **品牌：** 具名餐厅/连锁（例如 "Mimino" —— 在俄罗斯各地流行的格鲁吉亚主题连锁）→ 搜索地理分布
6. **沿海特征：** 里海海岸线 + 北高加索建筑 → 达吉斯坦/马哈奇卡拉

**关键技术 —— 餐厅/品牌地理定位：**
- 识别任何可读的商户名称或品牌标志
- 搜索该商户 + "locations" 或 "branches"
- 与其他视觉线索（海岸线、地形）交叉参考，精确定位具体分店
- Google Maps 商户搜索对具名场所非常有效

**后苏联视觉标记：**
- 板式公寓楼（khrushchyovka/brezhnevka）
- 带中央分隔带的宽阔林荫大道
- 混凝土公交站
- 独特的电线杆设计
- 苏联时期纪念碑和马赛克

---

## IP 地理定位与归属

**免费地理定位服务：**
```bash
# IP-API (no key required)
curl "http://ip-api.com/json/103.150.68.150"

# ipinfo.io
curl "https://ipinfo.io/103.150.68.150/json"
```

**孟加拉国 IP 段（KCTF 中常见）：**
- `103.150.x.x` - 孟加拉国 ISP
- 移动号段：+880 13/14/15/16/17/18/19

**关联位置与证据：**
- Windows 遥测（imprbeacons.dat）包含 `CIP` 字段
- 登录历史 API 可能显示 IP + OS 关联
- 通过 ASN 查询检测 VPN/代理

---

## Google Lens 裁剪区域搜索（UTCTF 2026）

**模式（W3W1/W3W2）：** 题目图像包含多个元素，但只有一个对识别有用。搜索前裁剪出相关部分。

**技术：**
1. 识别图像中最有辨识度的元素（商店招牌、建筑立面、地标）
2. 裁剪图像以隔离该元素 —— 移除增加噪声的周围上下文
3. 使用 Google Lens 搜索裁剪区域（`lens.google.com` 或在 Chrome 中右键 → "Search image with Google Lens"）
4. 查看视觉相似结果以识别具体位置或商户

**何时裁剪：**
- 店面：裁剪到仅店面与招牌
- 地标：裁剪到独特建筑特征
- 标牌：裁剪到仅标牌文字
- 教堂/建筑：裁剪到独特立面

**关键洞察：** Google Lens 对裁剪区域的表现明显优于完整场景图像。完整场景可能返回泛泛的风景结果，而裁剪后的商店招牌会返回带地址的确切商户。

**示例工作流（W3W2）：**
1. 题目图像显示带商店的街景
2. 裁剪到仅商店部分
3. Google Lens 识别商店及其位置
4. 在 Google Maps Street View 上验证
5. 将坐标转换为 What3Words

---

## 反射与镜像文本识读（UTCTF 2026）

**模式（W3W3）：** 图像中可见的文本是反射/镜像的（例如水面或玻璃中倒映的标牌）。必须反向读取文本以识别位置。

**技术：**
1. 识别图像中的反射文本（常见于水面倒影、玻璃表面、镜子）
2. 水平翻转图像以正常读取文本
3. 如果文本部分被遮挡，将可读部分作为前缀/后缀搜索：
   - "Aguas de Lind..." → 搜索 `"Aguas de Lind"` → 找到 "Aguas de Lindoia"
4. 使用识别出的文本在 Google Maps 上定位该地点

**部分文本搜索策略：**
```text
# Search with wildcards/partial terms
"Aguas de Lind"           # Quoted partial match
"Aguas de Lind" city      # Add context keyword
"Aguas de Lind*" brazil   # Add country if identifiable from image
```

**用于反射文本的图像翻转：**
```bash
# Flip image horizontally with ImageMagick
convert input.jpg -flop flipped.jpg

# Or with Python/PIL
python3 -c "
from PIL import Image
img = Image.open('input.jpg')
img.transpose(Image.FLIP_LEFT_RIGHT).save('flipped.jpg')
"
```

**关键洞察：** 当反射文本中的某个字母不明确（例如 "T" vs "I"）时，分别尝试两种变体进行搜索。带引号字符串的部分文本搜索对于仅 60-70% 文本可读的情况下识别地名很有效。

---

## What3Words（W3W）地理定位（UTCTF 2026）

**模式（W3W1/W3W2/W3W3）：** 某地点的照片。找到确切的 What3Words 地址（3 米精度网格）。Flag 格式：`utflag{word1.word2.word3}`。

**What3Words 基础：**
- 将整个世界划分为 3m x 3m 方格，每个方格有唯一的 3 词地址
- 单词属于特定语言（默认英语）
- 相邻方格的地址完全不同（无空间相关性）
- 网站：https://what3words.com/

**工作流：**
1. **识别地点**，使用标准地理定位技术（反向图像搜索、地标、标牌、建筑）
2. **获取精确 GPS 坐标**，来自 Google Maps 卫星视图
3. **将坐标转换为 W3W**，使用网站（在搜索栏输入坐标）
4. **微调：** 确切的 3m 方格很重要 —— 小幅度移动坐标以检查相邻方格

**坐标到 W3W 转换：**
```text
# Navigate to what3words.com and enter coordinates:
# Format: latitude, longitude (e.g., 30.2870, -97.7415)
# Or click on the map at the exact location

# The W3W API requires an API key (not always available in CTF):
# GET https://api.what3words.com/v3/convert-to-3wa?coordinates=30.2870,-97.7415&key=API_KEY
```

**常见陷阱：**
- **3m 精度很重要：** 建筑入口与其停车场可能有不同的 W3W 地址。匹配照片的确切视角。
- **相机位置 vs 主体：** W3W 地址可能指的是相机所在位置，而不是它指向的对象。
- **卫星 vs 街景：** Google Maps 图钉可能无法与实际 W3W 网格完美对齐。
- **附近有多栋建筑：** 教堂、商店和地标可能有多个候选方格。

**精确定位的技巧：**
- 使用 Google Street View 匹配确切相机角度
- 与 OpenStreetMap（OSM）交叉参考，获取精确建筑轮廓
- 围绕最佳猜测尝试 5-10 个相邻的 W3W 地址
- 题目图像通常显示某个具体特征（入口、标牌、地标）—— 找到那个确切地点
- **微地标匹配：** 识别题目图像中的小型独特特征（电线杆、小径上的石头、护柱、花盆），并在 Street View 中定位相同特征以精确定位确切的 3m 方格
- **背景建筑三角定位：** 从题目图像角度匹配背景中可见的建筑。在 Street View 中找到同样的建筑，然后确定相机必须位于何处才能产生相同透视
- **地理特征缩小范围：** 当你知道城市但不知道确切位置时，使用图像中可见的独特地理特征（湖泊、河流、海岸线）缩小搜索区域，然后再切换到 Street View

---

## 纪念性字母 / Letreiro 识别（UTCTF 2026）

**模式（W3W3）：** 拼出城市/地点名称的大型 3D 字母照片，通常倒映在水池中。在拉丁美洲城市中作为旅游地标很常见。

**识别线索：**
- 大型彩色 3D 方块字母
- 通常位于主广场（praça）或旅游区
- 可能包含当地语言的城市名称
- 装饰性水池中的倒影是常见设计

**搜索策略：**
- Google：`"letras monumentales" [city name]` 或 `"letreiro turístico" [city]`
- OpenStreetMap：搜索市中心附近标记为 `tourism=attraction` 的节点
- Google Maps：搜索 `[city name] sign` 或 `[city name] letters` 并查看照片

**关键洞察：** 这些纪念性字母装置（西班牙语 "letras monumentales"，葡萄牙语 "letreiro turístico"）在拉丁美洲城市极为常见。装置的精确 GPS 坐标可在 OpenStreetMap 或 Google Maps 照片图钉上找到。

---

## Google Maps 众包照片验证（MidnightCTF 2026）

**模式（Where was Chine）：** 通过将题目图像与该地点用户提交的 Google Maps 照片匹配来验证候选位置。

**工作流：**
1. 从其他 OSINT 线索（Strava GPS 路线、地址研究、社交媒体帖子）识别候选地点名称
2. 在 Google Maps 上搜索该地点名称
3. 点击地点图钉并浏览 **Photos** 标签页（用户提交的图像）
4. 将场景元素（建筑、树木、路径、水体、标牌）与题目图像比较
5. 匹配即确认位置 —— 地点名称通常就是 flag

**何时使用：** 在通过非视觉 OSINT（健身路线、地址、社交关系）缩小到候选位置后，使用 Google Maps 照片作为最终视觉确认。对游客上传大量照片的公园、广场和地标特别有用。

**关键洞察：** Google Maps 聚合了标记到特定地点的众包照片。即使反向图像搜索失败（因为题目图像是原创的、而非抓取的），同一物理场景仍会出现在游客照片中。按地点名称搜索，而不是按图像搜索。

---

## Overpass Turbo 空间查询（LAB'OSINT 2025）

**模式（Portrait robot）：** 在已知城市中找到地铁入口附近的特定商户（报刊亭）。Overpass Turbo 查询 OpenStreetMap 数据，以根据其他 POI 的半径范围按类型定位 POI。

**工具：** https://overpass-turbo.eu/

**示例 —— 查找巴塞罗那地铁入口 10m 内的报刊亭：**
```text
[out:json][timeout:25];
{{geocodeArea:Barcelona}}->.searchArea;

(
  node["railway"="subway_entrance"](area.searchArea);
)->.metros;

(
  node(around.metros:10)["shop"~"newsagent|kiosk"];
  way(around.metros:10)["shop"~"newsagent|kiosk"];
);

out body;
>;
out skel qt;
```

**OSINT 的常见查询模式：**
```text
# All cafes near train stations in a city
{{geocodeArea:CityName}}->.a;
node["railway"="station"](area.a)->.stations;
node(around.stations:50)["amenity"="cafe"];

# All ATMs in a neighborhood
node["amenity"="atm"]({{bbox}});

# Hotels near a specific coordinate (lat,lon)
node(around:200,48.8566,2.3522)["tourism"="hotel"];
```

**OSINT 题目的关键 OSM 标签：**

| 标签 | 值 |
|-----|--------|
| `shop` | `newsagent`, `kiosk`, `bakery`, `supermarket` |
| `amenity` | `cafe`, `restaurant`, `bank`, `atm`, `pharmacy` |
| `tourism` | `hotel`, `attraction`, `museum`, `viewpoint` |
| `railway` | `station`, `subway_entrance`, `halt` |

**关键洞察：** 当题目图像显示已知城市中交通站点附近的商户时，Overpass Turbo 可以查询交通节点小半径内该类型的商户，将候选缩小到少数位置。用 Google Street View 验证每个结果。`around` 操作符（临近过滤）是最有用的特性 —— 它替代了数小时的手动地图浏览。

---

## 带密钥编码的音乐主题地标地理定位（BSidesSF 2026）

**模式（strike-a-coord）：** 全球 14 张音乐主题地标的图像。对每个位置：
1. 通过视觉线索（标牌、建筑、旗帜、显著特征）识别地标
2. 每个地标都有音乐关联（作曲家出生地、音乐厅、音乐博物馆）
3. 每个位置的某个视觉元素映射到特定的钢琴键编号
4. 钢琴键编号序列编码 flag

使用的定位技术：
- **标牌/文本：** 可读标牌缩小到城市/国家（例如 "BTHVN" = 波恩的贝多芬出生地）
- **建筑风格：** 建筑材料、屋顶形状、窗户设计识别地区
- **国旗/徽章：** 可见的旗帜或政府建筑识别国家
- **Google Lens/反向图像搜索：** 匹配独特的建筑立面
- **Street View 确认：** 通过 Google Street View 验证候选位置

```python
# Piano key encoding: each landmark yields a key number (1-88)
# Key numbers map to characters
piano_keys = [35, 67, 42, ...]  # Recovered from each landmark

# Common encodings: direct ASCII, MIDI note numbers, or custom mapping
flag = ""
for key in piano_keys:
    # If keys map to ASCII: key + offset
    flag += chr(key + 32)  # Example offset
print(flag)
```

**关键洞察：** 多地点 OSINT 题目将传统地理定位（地标识别）与二级编码层结合。每个位置的 "piano key" 或 "musical note" 提取 flag 的一个字符。求解策略：先识别所有位置（较容易的部分），然后根据每个位置的数据点确定编码方案。

**何时识别：** 题目提供多张具有音乐或主题线索的图像。每张图像都需要单独地理定位。Flag 不在任何单一位置 —— 它编码在所有位置之中。

**参考：** BSidesSF 2026 "strike-a-coord"
