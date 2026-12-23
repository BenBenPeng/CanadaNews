# -*- coding: utf-8 -*-
# Local adaptation: region/year/genre filters only; upstream source:
# https://github.com/Li-Deng-Hui/ComponentProject/blob/master/py/懂片帝_1794795275729.py
# 懂片帝 - TVBox / 追剧影视 通用 Python 爬虫
# 站点：https://dongpian17.com
# 接口：/v1/* REST API（HMAC-SHA256 请求签名，换行分隔）
# 分类：大家都在看（全部/电影/剧集/短剧/动漫/综艺 × 日榜/周榜/月榜/总榜）
import sys
import json
import time
import hmac
import hashlib
import os
import requests

# ↓↓↓ TVBox Python 插件必需：base 包在上一级目录，这一行不能删 ↓↓↓
sys.path.append('..')

try:
    from base.spider import Spider as BaseSpider
except Exception:
    BaseSpider = None

requests.packages.urllib3.disable_warnings()

if BaseSpider is None:
    class BaseSpider(object):
        def __init__(self):
            self.extend = ''

        def init(self, extend=""):
            pass

        def getName(self):
            return ""

        def isVideoFormat(self, url):
            return False

        def manualVideoCheck(self):
            return False

        def destroy(self):
            pass

        def localProxy(self, param):
            return None

        def getDependence(self):
            # 硬契约：必须返回 list（空列表）。返回字符串会令壳加载依赖时抛异常。
            return []

        def fetch(self, url, params=None, headers=None, cookies=None,
                  timeout=15, verify=False, encoding="utf-8", **kwargs):
            resp = requests.get(url, params=params, headers=headers,
                                cookies=cookies, timeout=timeout,
                                verify=verify, **kwargs)
            resp.encoding = encoding
            return resp


class Spider(BaseSpider):

    # 请求签名密钥（硬编码于前端 movie-card-runtime，HMAC-SHA256，消息为 方法\n路径+查询\n时间戳\n随机数）
    SIGN_KEY = "8b9a908a05eac640e1ee06f52acaa741bfe4ba9e004eeffdbeb635e532e06666"

    # 分类映射：tab名 → kind 参数
    KINDS = [
        ("movie", "电影"),
        ("series", "剧集"),
        ("documentary", "纪录"),
        ("variety", "综艺"),
        ("anime", "动漫"),
    ]

    def __init__(self):
        try:
            super().__init__()
        except Exception:
            pass
        self.host = "https://dongpian17.com"
        self.name = "懂片帝"
        self.ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36"
        self.session = requests.Session()
        self.account = ""
        self.password = ""
        self.cookie_str = ""
        self._logged_in = False

    def init(self, extend=""):
        try:
            super().init(extend)
        except Exception:
            pass
        try:
            if not extend:
                extend = getattr(self, 'extend', '')
            if isinstance(extend, str):
                try:
                    ext = json.loads(extend) if extend.strip() else {}
                except Exception:
                    ext = {}
            elif isinstance(extend, dict):
                ext = extend
            else:
                ext = {}
            self.host = ext.get("host", self.host).rstrip("/")
            self.name = ext.get("name", self.name)
            self.ua = ext.get("ua", self.ua)
            # 账号配置：官方线路需登录播放，支持 account/password 或直接给 cookie
            self.account = ext.get("account", self.account)
            self.password = ext.get("password", self.password)
            self.cookie_str = ext.get("cookie", self.cookie_str)
            if self.cookie_str:
                self._apply_cookie(self.cookie_str)
                self._logged_in = True
            print("懂片帝 init: host={}, name={}".format(self.host, self.name))
        except Exception as e:
            print("懂片帝 init error: {}".format(e))

    # ================= 登录会话 =================

    def _apply_cookie(self, cookie_str):
        try:
            for kv in cookie_str.split(";"):
                kv = kv.strip()
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    self.session.cookies.set(k.strip(), v.strip())
        except Exception as e:
            print("懂片帝 apply cookie error: {}".format(e))

    def _login(self):
        """账号密码登录，成功后会话cookie保存在 session 中"""
        if not self.account or not self.password:
            return False
        try:
            path = "/v1/users/password/login"
            headers = self._headers("POST", path, "")
            headers["Content-Type"] = "application/json"
            resp = self.session.post(self.host + path, headers=headers,
                                     json={"account": self.account, "password": self.password},
                                     timeout=15, verify=False)
            data = json.loads(resp.text)
            if resp.status_code == 200 and not data.get("error"):
                self._logged_in = True
                print("懂片帝 login ok: {}".format(self.account))
                return True
            print("懂片帝 login fail: {}".format(resp.text[:200]))
        except Exception as e:
            print("懂片帝 login error: {}".format(e))
        return False

    def _anonymous_login(self):
        """注册匿名(游客)会话：POST /v1/users/anonymous，服务端种 ai_movie_session cookie。
        官方线路按游客账号配额计费，有游客会话即可免登录播放。"""
        try:
            import uuid
            path = "/v1/users/anonymous"
            headers = self._headers("POST", path, "")
            headers["Content-Type"] = "application/json"
            anon_id = "web_{}".format(uuid.uuid4())
            resp = self.session.post(self.host + path, headers=headers,
                                     json={"anonymous_id": anon_id},
                                     timeout=15, verify=False)
            if resp.status_code in (200, 201):
                self._logged_in = True
                print("懂片帝 anonymous session ok: {}".format(anon_id))
                return True
            print("懂片帝 anonymous fail: {} {}".format(resp.status_code, resp.text[:200]))
        except Exception as e:
            print("懂片帝 anonymous error: {}".format(e))
        return False

    def _ensure_login(self):
        if self._logged_in:
            return True
        # 优先账号密码登录（配额更高），否则注册匿名游客会话
        if self.account and self.password:
            return self._login()
        return self._anonymous_login()

    # ================= 签名请求 =================

    def _headers(self, method, path, search):
        ts = str(int(time.time() * 1000))
        nonce = os.urandom(16).hex()
        msg = "{}\n{}{}\n{}\n{}".format(method, path, search, ts, nonce)
        sign = hmac.new(self.SIGN_KEY.encode(), msg.encode(), hashlib.sha256).hexdigest()
        return {
            "User-Agent": self.ua,
            "Accept": "application/json",
            "x-ai-movie-client-name": "movie-search-frontend",
            "x-ai-movie-client-version": "1.0.0",
            "x-ai-movie-build-version": "dongpiandi-v2026.10.04.1-episode-resume-efd9a7f2e87e-web",
            "x-ai-movie-protocol-version": "2026-07-05.library-v2.playback-v1",
            "x-ai-movie-timestamp": ts,
            "x-ai-movie-nonce": nonce,
            "x-ai-movie-signature": sign,
        }

    def _get(self, path, search=""):
        try:
            resp = self.session.get(self.host + path + search,
                                    headers=self._headers("GET", path, search),
                                    timeout=15, verify=False)
            return json.loads(resp.text)
        except Exception as e:
            print("懂片帝 _get error {}: {}".format(path, e))
            return {}

    def _post(self, path, search, body):
        try:
            headers = self._headers("POST", path, search)
            headers["Content-Type"] = "application/json"
            resp = self.session.post(self.host + path + search, headers=headers,
                                     json=body, timeout=15, verify=False)
            return json.loads(resp.text)
        except Exception as e:
            print("懂片帝 _post error {}: {}".format(path, e))
            return {}

    def _resolve_line(self, ticket, retried=False):
        """resolve-line 二次解析，遇登录要求时自动登录重试一次"""
        d2 = self._post("/v1/playback/resolve-line", "?view=compact", {"ticket": ticket})
        if d2.get("code") == "playback_user_session_required" and not retried:
            if self._ensure_login():
                d2 = self._post("/v1/playback/resolve-line", "?view=compact", {"ticket": ticket})
        return d2.get("line", {}) or {}

    # ================= TVBox 接口 =================

    # Catalog labels taken from the corresponding public catalog interface.
    COMMON_AREAS = ["中国大陆", "中国香港", "中国台湾", "美国", "日本", "韩国", "英国", "法国", "印度", "加拿大", "泰国"]

    AREAS = {
        "movie": COMMON_AREAS + ["其他"],
        "series": COMMON_AREAS + ["其他"],
        "documentary": COMMON_AREAS + ["其他"],
        "anime": ["中国大陆", "中国香港", "中国台湾", "日本", "韩国", "美国", "其他"],
        "variety": COMMON_AREAS + ["其他"],
    }

    GENRES = {
        "movie": ["剧情", "爱情", "悬疑", "犯罪", "喜剧", "古装", "动作", "奇幻", "科幻", "惊悚", "恐怖", "冒险", "战争", "家庭", "武侠"],
        "series": ["剧情", "爱情", "悬疑", "犯罪", "喜剧", "古装", "动作", "奇幻", "都市"],
        "documentary": ["纪录片", "历史", "自然", "人文", "科技"],
        "anime": ["剧情", "恋爱", "悬疑", "喜剧", "动作", "奇幻", "科幻", "冒险", "热血"],
        "variety": ["综艺", "真人秀", "大陆综艺", "国产综艺", "日韩综艺", "欧美综艺", "音乐", "脱口秀", "晚会", "游戏", "美食"],
    }

    def homeContent(self, filter):
        classes = [{"type_id": tid, "type_name": tname} for tid, tname in self.KINDS]

        def options(values, short_area=False, anime=False):
            names = {"中国大陆": "大陆", "中国香港": "香港", "中国台湾": "台湾"} if short_area else {}
            if anime and short_area:
                names["中国大陆"] = "中国"
            return [{"n": "全部", "v": ""}] + [{"n": names.get(value, value), "v": value} for value in values]

        def combined(groups):
            return list(dict.fromkeys(value for values in groups.values() for value in values))

        filters = {}
        if filter:
            years = [str(y) for y in range(int(time.strftime("%Y")), 1979, -1)]
            for tid, _ in self.KINDS:
                filters[tid] = [
                    {"key": "area", "name": "地区", "value": options(self.AREAS.get(tid, combined(self.AREAS)), short_area=True, anime=tid == "anime")},
                    {"key": "year", "name": "年份", "value": options(years)},
                    {"key": "genre", "name": "类型", "value": options(self.GENRES.get(tid, combined(self.GENRES)))},
                ]
        return {"class": classes, "filters": filters}

    def homeVideoContent(self):
        return {"list": self.categoryContent("movie", "1", False, {})["list"]}

    def categoryContent(self, tid, pg, filter, extend):
        from urllib.parse import urlencode
        if isinstance(extend, str):
            try:
                extend = json.loads(extend)
            except (TypeError, ValueError):
                extend = {}
        if not isinstance(extend, dict):
            extend = {}

        # Always browse the full catalog; ignore old cached ranking selections.
        if not tid or tid == "all":
            tid = "movie"
        params = {"page": pg, "limit": 20, "kind": tid}
        if tid == "series":
            params["exclude_kinds"] = "short_drama"
            params["exclude_genres"] = "短剧,微短剧,AI短剧,网络短剧,竖屏短剧,横屏短剧,小短剧,迷你短剧,网剧,网络剧,网络电视剧"
        # Unfiltered catalog is returned in descending updated_at order by the server.
        if tid and tid != "all":
            for key in ("area", "year", "genre"):
                value = extend.get(key)
                if not value:
                    continue
                if key == "area" and value == "其他" and tid in ("movie", "series", "documentary", "variety", "anime"):
                    excluded = self.AREAS["anime"][:-1] if tid == "anime" else self.COMMON_AREAS
                    params["exclude_areas"] = ",".join(excluded)
                else:
                    params[key] = str(value)

        search = "?" + urlencode(params)
        data = self._get("/v1/browse/catalog", search)

        videos = []
        for card in data.get("cards", []):
            # Some short dramas are incorrectly marked as series by the catalog.
            if tid == "series":
                genres = card.get("genres") or []
                if isinstance(genres, str):
                    genres = [genres]
                if card.get("content_kind") == "short_drama" or any(any(mark in str(tag) for mark in ("短剧", "网剧", "网络剧", "网络电视剧")) for tag in genres):
                    continue
            videos.append(self._parse_card(card))

        pagination = data.get("pagination", {}) or {}
        has_more = bool(pagination.get("has_more"))
        try:
            page = int(pg)
        except Exception:
            page = 1
        pagecount = page + 1 if has_more else page

        return {
            "page": page,
            "pagecount": pagecount,
            "limit": 20,
            "total": pagecount * 20,
            "list": videos,
        }

    def detailContent(self, ids):
        vid = ids[0] if isinstance(ids, list) else ids
        data = self._get("/v1/catalog/" + vid)
        card = data.get("card", data) if isinstance(data, dict) else {}

        episodes = card.get("episodes") or []
        # 详情内嵌剧集不全时，走剧集分页接口补齐
        episode_count = card.get("episode_count") or len(episodes)
        if episode_count > len(episodes):
            episodes = self._fetch_all_episodes(vid, episodes)

        play_urls = []
        for ep in episodes:
            title = ep.get("title") or ep.get("display_name") or "第{}集".format(ep.get("number", ""))
            token = ep.get("token", "")
            if token:
                play_urls.append("{}${}".format(title, token))

        vod = self._parse_card(card)
        vod["vod_id"] = vid

        # 用第1集 token 拉取线路列表，把官方线路写到播放来源，可切换播放
        lines = []
        if episodes:
            first_token = episodes[0].get("token", "")
            if first_token:
                rdata = self._get("/v1/playback/resolve/" + first_token, "?view=compact")
                lines = rdata.get("line_options", []) or []
        # 只保留官方线路，屏蔽普通资源站线路
        lines = [ln for ln in lines if self._is_official_line(ln)]
        # 4K线路排到最前面（稳定排序，其余保持接口返回顺序）
        lines.sort(key=lambda ln: 0 if "4K" in (ln.get("label") or "").upper() else 1)

        if lines and play_urls:
            froms = []
            urls_per_line = []
            used_names = {}
            for ln in lines:
                label = ln.get("label") or ln.get("play_from") or ln.get("provider_id") or "线路"
                label = self._short_line_name(label)
                # 同名线路去重（加序号）
                if label in used_names:
                    used_names[label] += 1
                    label = "{}{}".format(label, used_names[label])
                else:
                    used_names[label] = 1
                froms.append(label)
                # 绑定“线路短名”而非第1集的 line_id：line_id 按集隔离，跨集必失效；
                # 用跨集稳定的短名，playerContent 才能对每一集都按名命中当前集线路。
                line_hint = label
                eps_urls = []
                for pu in play_urls:
                    title, token = pu.split("$", 1)
                    eps_urls.append("{}${}@@{}".format(title, token, line_hint))
                urls_per_line.append("#".join(eps_urls))
            if froms:
                vod["vod_play_from"] = "$$$".join(froms)
                vod["vod_play_url"] = "$$$".join(urls_per_line)
            else:
                vod["vod_play_from"] = self.name
                vod["vod_play_url"] = "#".join(play_urls)
        else:
            vod["vod_play_from"] = self.name
            vod["vod_play_url"] = "#".join(play_urls)
        return {"list": [vod]}

    def searchContent(self, key, quick):
        try:
            from urllib.parse import quote
            q = quote(key)
        except Exception:
            q = key
        data = self._get("/v1/browse/catalog", "?q={}&page=1&limit=20".format(q))
        videos = []
        for card in data.get("cards", []):
            videos.append(self._parse_card(card))
        return {"list": videos}

    def playerContent(self, flag, id, vipFlags):
        token = id
        hint = ""
        # 详情页写入格式：token@@线路短名（跨集稳定；旧格式为线路ID，亦可兼容）
        if "@@" in id:
            token, hint = id.split("@@", 1)

        data = self._get("/v1/playback/resolve/" + token, "?view=compact")
        lines = data.get("line_options", []) or []

        play_url = ""
        url_kind = ""

        # 指定线路：先按 id 精确命中；否则按 hint / flag 的短名或 label 匹配（跨集可靠）
        target = None
        if hint:
            for ln in lines:
                if ln.get("id") == hint:
                    target = ln
                    break
            if target is None:
                for ln in lines:
                    if self._short_line_name(ln.get("label") or "") == hint or (ln.get("label") or "") == hint:
                        target = ln
                        break
        if target is None and flag and flag != self.name:
            for ln in lines:
                if (ln.get("label") or "") == flag or (ln.get("play_from") or "") == flag \
                        or self._short_line_name(ln.get("label") or "") == flag:
                    target = ln
                    break

        if target is not None:
            if target.get("url_kind") == "m3u8" and not target.get("resolve_required") and target.get("url"):
                play_url = target["url"]
                url_kind = "m3u8"
            else:
                ticket = (target.get("url") or "").replace("resolve://", "")
                if ticket:
                    line = self._resolve_line(ticket)
                    if line.get("url"):
                        play_url = line["url"]
                        url_kind = line.get("url_kind", "")

        # 回退候选：官方线路优先，全部失败才轮到普通线路（保证能播）
        official_lines = [ln for ln in lines if self._is_official_line(ln)]
        fallback_lines = official_lines + [ln for ln in lines if ln not in official_lines]

        # 未指定线路或指定线路失败：先试官方线路 resolve-line 二次解析
        if not play_url:
            candidates = [ln for ln in fallback_lines if ln.get("selected")] or fallback_lines
            for ln in candidates:
                ticket = (ln.get("url") or "").replace("resolve://", "")
                if not ticket:
                    continue
                line = self._resolve_line(ticket)
                if line.get("url"):
                    play_url = line["url"]
                    url_kind = line.get("url_kind", "")
                    break

        # 最后兜底：免解析的 m3u8 直链线路（普通线路，按返回顺序）
        if not play_url:
            for ln in fallback_lines:
                if ln.get("url_kind") == "m3u8" and not ln.get("resolve_required") and ln.get("url"):
                    play_url = ln["url"]
                    url_kind = "m3u8"
                    break

        return {
            "parse": 0,
            "playUrl": "",
            "url": play_url,
            "header": {"User-Agent": self.ua},
        }

    # ↓↓↓ TVBox 框架 base.spider 抽象方法必须实现，缺失会导致实例化失败 ↓↓↓
    def getName(self):
        return self.name

    def getDependence(self):
        # 硬契约：必须返回 list（空列表）。返回字符串会令壳加载依赖时抛异常。
        return []

    def localProxy(self, param):
        return None

    def isVideoFormat(self, url):
        return False

    def manualVideoCheck(self):
        return False

    def destroy(self):
        pass

    # ================= 工具方法 =================

    def _short_line_name(self, label):
        """线路显示名简化：'1080P-官方Z · 普通话' -> '官方Z'；
        含4K的保留4K前缀以区分（'4K海外-官方C' -> '4K官方C'）；其他原样返回"""
        if "官方" in label:
            base = label.split("·")[0].strip()
            for seg in reversed(base.split("-")):
                if "官方" in seg:
                    name = seg.strip()
                    if "4K" in base.upper() and not name.upper().startswith("4K"):
                        name = "4K" + name
                    return name
        return label

    def _is_official_line(self, ln):
        """官方线路：label含"官方"，或 provider_id 为 official-*/bytevod-*"""
        label = ln.get("label") or ""
        provider = (ln.get("provider_id") or "").lower()
        if "官方" in label:
            return True
        if provider.startswith("official") or provider.startswith("bytevod"):
            return True
        return False

    def _fetch_all_episodes(self, vid, inline_eps):
        episodes = list(inline_eps)
        try:
            offset = len(episodes)
            while True:
                data = self._get("/v1/catalog/{}/episodes".format(vid),
                                 "?limit=48&offset={}".format(offset))
                eps = data.get("episodes", []) or []
                if not eps:
                    break
                episodes.extend(eps)
                page_info = data.get("episode_pagination", {}) or {}
                if not page_info.get("has_more"):
                    break
                offset += len(eps)
        except Exception as e:
            print("懂片帝 fetch episodes error: {}".format(e))
        return episodes

    def _parse_card(self, card):
        remarks = card.get("remarks", "") or ""
        heat = card.get("heat_value")
        return {
            "vod_id": str(card.get("id", "")),
            "vod_name": card.get("title", "") or card.get("normalized_title", ""),
            "vod_pic": card.get("poster_url", "") or card.get("backdrop_url", ""),
            "vod_remarks": remarks,
            "vod_year": str(card.get("year", "") or ""),
            "vod_area": card.get("area", "") or "",
            "vod_director": "、".join(card.get("directors", []) or []),
            "vod_actor": "、".join(card.get("actors", []) or []),
            "vod_content": card.get("content", "") or card.get("description", "") or card.get("blurb", ""),
        }
