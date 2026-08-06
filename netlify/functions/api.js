// ============================================================
// 周六值班报名系统 - Netlify Serverless Function
// 部署：上传到 GitHub + 连接 Netlify 一键部署
// 配置：所有参数通过 Netlify 环境变量设置
// ============================================================

const https = require('https');
const crypto = require('crypto');
const { URL } = require('url');

// ====== 从环境变量加载配置 ======
function getConfig() {
    return {
        FEISHU_APP_ID: process.env.FEISHU_APP_ID || '',
        FEISHU_APP_SECRET: process.env.FEISHU_APP_SECRET || '',
        FEISHU_REDIRECT_URI: process.env.FEISHU_REDIRECT_URI || '',
        BITABLE_APP_TOKEN: process.env.BITABLE_APP_TOKEN || '',
        TABLE_SIGNUP_ID: process.env.TABLE_SIGNUP_ID || '',
        TABLE_CONFIG_ID: process.env.TABLE_CONFIG_ID || '',
        ADMIN_PASSWORD: process.env.ADMIN_PASSWORD || '888888',
        ADMIN_FEISHU_IDS: (process.env.ADMIN_FEISHU_IDS || '').split(',').filter(Boolean),
        SESSION_SECRET: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
        PLATFORM_START_TIME: process.env.PLATFORM_START_TIME || '2026-01-01 00:00',
        PLATFORM_END_TIME: process.env.PLATFORM_END_TIME || '2026-12-31 23:59',
        FIELD_DATE: process.env.FIELD_DATE || '日期',
        FIELD_NAME: process.env.FIELD_NAME || '姓名',
        FIELD_MONTH: process.env.FIELD_MONTH || '月份',
        FIELD_SIGNUP_TIME: process.env.FIELD_SIGNUP_TIME || '报名时间',
        FIELD_SLOTS: process.env.FIELD_SLOTS || '名额',
    };
}

// ====== JWT 会话（无状态，适配 Serverless） ======
function signJWT(payload, secret) {
    const h = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
    const b = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const s = crypto.createHmac('sha256', secret).update(h + '.' + b).digest('base64url');
    return h + '.' + b + '.' + s;
}

function verifyJWT(token, secret) {
    try {
        const [h, b, s] = token.split('.');
        if (!h || !b || !s) return null;
        const expected = crypto.createHmac('sha256', secret).update(h + '.' + b).digest('base64url');
        if (s !== expected) return null;
        const payload = JSON.parse(Buffer.from(b, 'base64url').toString());
        if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) return null;
        return payload;
    } catch (e) { return null; }
}

// ====== 工具函数 ======
function httpsRequest(url, options, body) {
    return new Promise((resolve, reject) => {
        const u = new URL(url);
        const opts = {
            hostname: u.hostname, port: 443,
            path: u.pathname + u.search,
            method: options.method || 'GET',
            headers: options.headers || {},
            timeout: 15000,
        };
        const req = https.request(opts, (res) => {
            let data = '';
            res.on('data', chunk => data += chunk);
            res.on('end', () => {
                try { resolve(JSON.parse(data)); } catch (e) { resolve(data); }
            });
        });
        req.on('timeout', () => { req.destroy(); reject(new Error('请求超时')); });
        req.on('error', reject);
        if (body) req.write(typeof body === 'string' ? body : JSON.stringify(body));
        req.end();
    });
}

function readField(val) {
    if (val === null || val === undefined) return '';
    if (typeof val === 'number') return val;
    if (typeof val === 'string') return val;
    if (Array.isArray(val)) return val.map(seg => (seg && seg.text !== undefined) ? seg.text : '').join('');
    if (typeof val === 'object' && val.text !== undefined) return val.text;
    return String(val);
}

function readNum(val, def) {
    if (val === null || val === undefined) return def;
    if (typeof val === 'number') return val;
    const n = Number(readField(val));
    return isNaN(n) ? def : n;
}

function formatDateLocal(d) {
    return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
}

// ====== 飞书 Token ======
let tenantTokenCache = { token: '', expires: 0 };

async function getTenantToken(CFG) {
    if (tenantTokenCache.token && Date.now() < tenantTokenCache.expires) return tenantTokenCache.token;
    const data = await httpsRequest(
        'https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal',
        { method: 'POST', headers: { 'Content-Type': 'application/json' } },
        { app_id: CFG.FEISHU_APP_ID, app_secret: CFG.FEISHU_APP_SECRET }
    );
    if (data.code !== 0) throw new Error('获取飞书token失败: ' + (data.msg || data.code));
    tenantTokenCache = { token: data.tenant_access_token, expires: Date.now() + 7000000 };
    return data.tenant_access_token;
}

async function getAppAccessToken(CFG) {
    const data = await httpsRequest(
        'https://open.feishu.cn/open-apis/auth/v3/app_access_token/internal',
        { method: 'POST', headers: { 'Content-Type': 'application/json' } },
        { app_id: CFG.FEISHU_APP_ID, app_secret: CFG.FEISHU_APP_SECRET }
    );
    if (data.code !== 0) throw new Error('获取app_access_token失败: ' + (data.msg || data.code));
    return data.app_access_token;
}

// ====== 飞书 OAuth ======
async function getOAuthUserInfo(code, CFG) {
    const appToken = await getAppAccessToken(CFG);
    const tokenData = await httpsRequest(
        'https://open.feishu.cn/open-apis/authen/v1/oidc/access_token',
        { method: 'POST', headers: { 'Authorization': `Bearer ${appToken}`, 'Content-Type': 'application/json' } },
        { grant_type: 'authorization_code', code }
    );
    if (tokenData.code !== 0) throw new Error('飞书登录验证失败: ' + (tokenData.msg || tokenData.code));
    const userData = await httpsRequest(
        'https://open.feishu.cn/open-apis/authen/v1/user_info',
        { method: 'GET', headers: { 'Authorization': `Bearer ${tokenData.data.access_token}` } }
    );
    if (userData.code !== 0) throw new Error('获取用户信息失败: ' + (userData.msg || userData.code));
    return {
        name: userData.data.name || userData.data.en_name || '飞书用户',
        avatar_url: userData.data.avatar_url || '',
        open_id: userData.data.open_id || '',
        union_id: userData.data.union_id || '',
    };
}

// ====== 节假日 API ======
const holidayCache = {};

async function fetchHolidays(year) {
    if (holidayCache[year] && Date.now() < holidayCache[year].expires) return holidayCache[year].data;
    try {
        const data = await httpsRequest(
            `https://timor.tech/api/holiday/year/${year}`,
            { method: 'GET', headers: { 'User-Agent': 'DutySignup/2.2' } }
        );
        if (data && data.code === 0 && data.holiday) {
            holidayCache[year] = { data: data.holiday, expires: Date.now() + 86400000 };
            return data.holiday;
        }
    } catch (e) { console.error('获取节假日数据失败:', e.message); }
    return null;
}

async function getDutyDates(month) {
    const [year, mon] = month.split('-').map(Number);
    const holidays = await fetchHolidays(year);
    const allSaturdays = [];
    const d = new Date(year, mon - 1, 1);
    while (d.getMonth() === mon - 1) {
        if (d.getDay() === 6) allSaturdays.push(formatDateLocal(d));
        d.setDate(d.getDate() + 1);
    }
    if (!holidays) return allSaturdays;
    return allSaturdays.filter(dateStr => {
        const hi = holidays[dateStr];
        if (hi && hi.holiday === true) return false;  // 法定节假日
        if (hi && hi.holiday === false) return false; // 调休工作日
        return true;
    });
}

// ====== 飞书多维表格 API ======
const BASE = 'https://open.feishu.cn/open-apis/bitable/v1';

function buildFilter(conditions) {
    return {
        conjunction: 'and',
        conditions: conditions.map(c => ({
            field_name: c.field,
            operator: c.operator || 'is',
            value: c.value,
        })),
    };
}

async function searchRecords(token, tableId, filter, CFG) {
    let all = [], pageToken = '', hasMore = true;
    while (hasMore) {
        const body = { page_size: 100 };
        if (filter) body.filter = filter;
        if (pageToken) body.page_token = pageToken;
        const url = `${BASE}/apps/${CFG.BITABLE_APP_TOKEN}/tables/${tableId}/records/search`;
        const data = await httpsRequest(url, {
            method: 'POST',
            headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' },
        }, body);
        if (data.code !== 0) {
            console.error('[Bitable查询失败]', JSON.stringify({ url, tableId, body, response: data }));
            if (data.code === 1254043 || data.code === 1254607) return [];
            if (data.msg && String(data.msg).includes('no records')) return [];
            throw new Error('查询失败: ' + (data.msg || data.code) + ' (code:' + (data.code || '?') + ')');
        }
        all = all.concat(data.data?.items || []);
        pageToken = data.data?.page_token || '';
        hasMore = data.data?.has_more || false;
    }
    return all;
}

async function createRecord(token, tableId, fields, CFG) {
    const data = await httpsRequest(`${BASE}/apps/${CFG.BITABLE_APP_TOKEN}/tables/${tableId}/records`, {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' },
    }, { fields });
    if (data.code !== 0) {
        console.error('[Bitable创建失败]', JSON.stringify({ tableId, fields, response: data }));
        throw new Error('创建失败: ' + (data.msg || data.code));
    }
    return data.data;
}

async function updateRecord(token, tableId, recordId, fields, CFG) {
    const data = await httpsRequest(`${BASE}/apps/${CFG.BITABLE_APP_TOKEN}/tables/${tableId}/records/${recordId}`, {
        method: 'PUT',
        headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' },
    }, { fields });
    if (data.code !== 0) {
        console.error('[Bitable更新失败]', JSON.stringify({ tableId, recordId, fields, response: data }));
        throw new Error('更新失败: ' + (data.msg || data.code));
    }
    return data.data;
}

async function deleteRecord(token, tableId, recordId, CFG) {
    const data = await httpsRequest(`${BASE}/apps/${CFG.BITABLE_APP_TOKEN}/tables/${tableId}/records/${recordId}`, {
        method: 'DELETE',
        headers: { 'Authorization': `Bearer ${token}` },
    }, null);
    if (data.code !== 0) {
        console.error('[Bitable删除失败]', JSON.stringify({ tableId, recordId, response: data }));
        throw new Error('删除失败: ' + (data.msg || data.code));
    }
}

async function getTableFields(token, tableId, CFG) {
    const data = await httpsRequest(`${BASE}/apps/${CFG.BITABLE_APP_TOKEN}/tables/${tableId}/fields`, {
        method: 'GET',
        headers: { 'Authorization': `Bearer ${token}` },
    }, null);
    if (data.code !== 0) throw new Error('获取字段列表失败: ' + (data.msg || data.code));
    return (data.data?.items || []).map(f => ({
        field_name: f.field_name, field_type: f.type, field_id: f.field_id,
    }));
}

// ====== 业务逻辑 ======
function isPlatformOpen(CFG) {
    const now = new Date();
    const start = new Date(CFG.PLATFORM_START_TIME);
    const end = new Date(CFG.PLATFORM_END_TIME);
    return now >= start && now <= end;
}

function canAccessMonth(user, month) {
    if (user.isAdmin) return true;
    const now = new Date();
    const cur = now.getFullYear() + '-' + String(now.getMonth() + 1).padStart(2, '0');
    const next = new Date(now.getFullYear(), now.getMonth() + 1, 1);
    const nextStr = next.getFullYear() + '-' + String(next.getMonth() + 1).padStart(2, '0');
    return month === cur || month === nextStr;
}

async function getEffectiveDates(month, CFG) {
    const autoDates = await getDutyDates(month);
    // 从 Bitable 配置表读取实际启用的日期（作为管理标记）
    const token = await getTenantToken(CFG);
    const configs = await searchRecords(token, CFG.TABLE_CONFIG_ID, buildFilter([{ field: CFG.FIELD_MONTH, value: [month] }]), CFG);
    const configDateSet = new Set(configs.map(r => readField(r.fields[CFG.FIELD_DATE])));
    let effective = [...autoDates];
    // 如果配置表中已有该月记录，则使用配置表作为准绳
    if (configs.length > 0) {
        effective = [...configDateSet].sort();
    }
    return effective;
}

async function getDutyData(month, user, CFG) {
    if (!canAccessMonth(user, month)) throw new Error('权限不足：只能查看当前月份和下个月的值班');
    const token = await getTenantToken(CFG);
    const effectiveDates = await getEffectiveDates(month, CFG);

    const mf = buildFilter([{ field: CFG.FIELD_MONTH, value: [month] }]);
    const [signups, configs] = await Promise.all([
        searchRecords(token, CFG.TABLE_SIGNUP_ID, mf, CFG),
        searchRecords(token, CFG.TABLE_CONFIG_ID, mf, CFG),
    ]);

    const configMap = {};
    configs.forEach(r => {
        const dt = readField(r.fields[CFG.FIELD_DATE]);
        if (dt) configMap[dt] = readNum(r.fields[CFG.FIELD_SLOTS], 6);
    });

    // 自动创建缺失的配置记录
    for (const ds of effectiveDates) {
        if (!configMap[ds]) {
            try {
                const cf = {};
                cf[CFG.FIELD_DATE] = ds;
                cf[CFG.FIELD_MONTH] = month;
                cf[CFG.FIELD_SLOTS] = 6;
                await createRecord(token, CFG.TABLE_CONFIG_ID, cf, CFG);
                configMap[ds] = 6;
            } catch (e) { configMap[ds] = 6; }
        }
    }

    const data = {};
    effectiveDates.forEach(ds => { data[ds] = { slots: configMap[ds] || 6, signups: [] }; });
    signups.forEach(r => {
        const ds = readField(r.fields[CFG.FIELD_DATE]);
        if (data[ds]) {
            data[ds].signups.push({
                name: readField(r.fields[CFG.FIELD_NAME]),
                record_id: r.record_id,
                time: readField(r.fields[CFG.FIELD_SIGNUP_TIME]),
            });
        }
    });
    return { month, dates: effectiveDates, data };
}

async function doSignup(date, name, user, CFG) {
    if (!user.isAdmin && !isPlatformOpen(CFG)) throw new Error('当前不在平台开放时间内');
    const month = date.substring(0, 7);
    if (!user.isAdmin && !canAccessMonth(user, month)) throw new Error('只能报名当前月份或下个月');
    const token = await getTenantToken(CFG);
    const dateFilter = buildFilter([{ field: CFG.FIELD_DATE, value: [date] }]);
    const existFilter = buildFilter([{ field: CFG.FIELD_DATE, value: [date] }, { field: CFG.FIELD_NAME, value: [name] }]);
    const [existing, allSignups, configs] = await Promise.all([
        searchRecords(token, CFG.TABLE_SIGNUP_ID, existFilter, CFG),
        searchRecords(token, CFG.TABLE_SIGNUP_ID, dateFilter, CFG),
        searchRecords(token, CFG.TABLE_CONFIG_ID, dateFilter, CFG),
    ]);
    if (existing.length > 0) throw new Error('你已报名该日期');
    const max = configs.length > 0 ? readNum(configs[0].fields[CFG.FIELD_SLOTS], 6) : 6;
    if (allSignups.length >= max) throw new Error('名额已满');
    const now = new Date().toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai' });
    const fields = {};
    fields[CFG.FIELD_DATE] = date;
    fields[CFG.FIELD_NAME] = name;
    fields[CFG.FIELD_MONTH] = month;
    fields[CFG.FIELD_SIGNUP_TIME] = now;
    const result = await createRecord(token, CFG.TABLE_SIGNUP_ID, fields, CFG);
    return { success: true, record_id: result.record?.record_id };
}

async function doCancel(date, name, record_id, user, CFG) {
    if (!user.isAdmin && !isPlatformOpen(CFG)) throw new Error('当前不在平台开放时间内');
    const token = await getTenantToken(CFG);
    if (record_id && record_id !== 'pending') {
        try { await deleteRecord(token, CFG.TABLE_SIGNUP_ID, record_id, CFG); return { success: true }; } catch (e) {}
    }
    const records = await searchRecords(token, CFG.TABLE_SIGNUP_ID,
        buildFilter([{ field: CFG.FIELD_DATE, value: [date] }, { field: CFG.FIELD_NAME, value: [name] }]), CFG);
    if (records.length === 0) throw new Error('未找到报名记录');
    await deleteRecord(token, CFG.TABLE_SIGNUP_ID, records[0].record_id, CFG);
    return { success: true };
}

async function setSlots(date, slots, user, CFG) {
    if (!user.isAdmin) throw new Error('权限不足');
    const num = Number(slots);
    if (isNaN(num) || num < 1 || num > 30) throw new Error('名额需在1-30之间');
    const token = await getTenantToken(CFG);
    const month = date.substring(0, 7);
    const existing = await searchRecords(token, CFG.TABLE_CONFIG_ID,
        buildFilter([{ field: CFG.FIELD_DATE, value: [date] }]), CFG);
    if (existing.length > 0) {
        const uf = {};
        uf[CFG.FIELD_SLOTS] = num;
        uf[CFG.FIELD_MONTH] = month;
        await updateRecord(token, CFG.TABLE_CONFIG_ID, existing[0].record_id, uf, CFG);
    } else {
        const cf = {};
        cf[CFG.FIELD_DATE] = date;
        cf[CFG.FIELD_MONTH] = month;
        cf[CFG.FIELD_SLOTS] = num;
        await createRecord(token, CFG.TABLE_CONFIG_ID, cf, CFG);
    }
    return { success: true, slots: num };
}

async function adminRemove(date, name, record_id, user, CFG) {
    if (!user.isAdmin) throw new Error('权限不足');
    const token = await getTenantToken(CFG);
    if (record_id && record_id !== 'pending') {
        try { await deleteRecord(token, CFG.TABLE_SIGNUP_ID, record_id, CFG); return { success: true }; } catch (e) {}
    }
    const records = await searchRecords(token, CFG.TABLE_SIGNUP_ID,
        buildFilter([{ field: CFG.FIELD_DATE, value: [date] }, { field: CFG.FIELD_NAME, value: [name] }]), CFG);
    if (records.length === 0) throw new Error('未找到记录');
    await deleteRecord(token, CFG.TABLE_SIGNUP_ID, records[0].record_id, CFG);
    return { success: true };
}

async function adminAddDate(month, date, slots, user, CFG) {
    if (!user.isAdmin) throw new Error('权限不足');
    const num = Number(slots) || 6;
    if (num < 1 || num > 30) throw new Error('名额需在1-30之间');
    const token = await getTenantToken(CFG);
    const existing = await searchRecords(token, CFG.TABLE_CONFIG_ID,
        buildFilter([{ field: CFG.FIELD_DATE, value: [date] }]), CFG);
    if (existing.length > 0) {
        const uf = {};
        uf[CFG.FIELD_SLOTS] = num;
        uf[CFG.FIELD_MONTH] = month;
        await updateRecord(token, CFG.TABLE_CONFIG_ID, existing[0].record_id, uf, CFG);
    } else {
        const cf = {};
        cf[CFG.FIELD_DATE] = date;
        cf[CFG.FIELD_MONTH] = month;
        cf[CFG.FIELD_SLOTS] = num;
        await createRecord(token, CFG.TABLE_CONFIG_ID, cf, CFG);
    }
    return { success: true, date, slots: num };
}

async function adminRemoveDate(month, date, user, CFG) {
    if (!user.isAdmin) throw new Error('权限不足');
    const token = await getTenantToken(CFG);
    const existing = await searchRecords(token, CFG.TABLE_CONFIG_ID,
        buildFilter([{ field: CFG.FIELD_DATE, value: [date] }]), CFG);
    for (const r of existing) {
        await deleteRecord(token, CFG.TABLE_CONFIG_ID, r.record_id, CFG);
    }
    return { success: true, date };
}

async function adminRegenerate(month, user, CFG) {
    if (!user.isAdmin) throw new Error('权限不足');
    const token = await getTenantToken(CFG);
    // 删除该月所有配置记录
    const existing = await searchRecords(token, CFG.TABLE_CONFIG_ID,
        buildFilter([{ field: CFG.FIELD_MONTH, value: [month] }]), CFG);
    for (const r of existing) {
        await deleteRecord(token, CFG.TABLE_CONFIG_ID, r.record_id, CFG);
    }
    // 重新生成
    const autoDates = await getDutyDates(month);
    for (const date of autoDates) {
        const cf = {};
        cf[CFG.FIELD_DATE] = date;
        cf[CFG.FIELD_MONTH] = month;
        cf[CFG.FIELD_SLOTS] = 6;
        await createRecord(token, CFG.TABLE_CONFIG_ID, cf, CFG);
    }
    return { success: true, dates: autoDates };
}

// ====== HTTP 响应工具 ======
function jsonResponse(data, status = 200, extraHeaders = {}) {
    return {
        statusCode: status,
        headers: {
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Credentials': 'true',
            ...extraHeaders,
        },
        body: JSON.stringify(data),
    };
}

function htmlResponse(html, status = 200) {
    return {
        statusCode: status,
        headers: { 'Content-Type': 'text/html;charset=UTF-8' },
        body: html,
    };
}

function redirectResponse(url) {
    return {
        statusCode: 302,
        headers: { 'Location': url },
        body: '',
    };
}

// ====== 主 Handler ======
exports.handler = async (event, context) => {
    const CFG = getConfig();
    const method = event.httpMethod;
    const path = event.path.replace(/^\/\.netlify\/functions\/api\/?/, '/').replace(/^\/api\//, '/').replace(/\/+$/, '') || '/';

    // 解析 query
    const queryParams = event.queryStringParameters || {};

    // 解析 body
    let body = {};
    if (event.body) {
        try { body = JSON.parse(event.body); } catch (e) { body = {}; }
    }

    // 解析 cookie
    const cookies = {};
    const cookieHeader = event.headers?.cookie || '';
    cookieHeader.split(';').forEach(pair => {
        const [k, v] = pair.trim().split('=');
        if (k) cookies[k] = decodeURIComponent(v || '');
    });

    // 获取当前用户
    function getCurrentUser() {
        const token = cookies.session;
        if (!token) return null;
        return verifyJWT(token, CFG.SESSION_SECRET);
    }

    function requireAuth() {
        const user = getCurrentUser();
        if (!user) throw new Error('UNAUTHORIZED');
        return user;
    }

    function requireAdmin() {
        const user = requireAuth();
        if (!user.isAdmin) throw new Error('权限不足');
        return user;
    }

    // 设置 session cookie
    function setSessionCookie(user) {
        const payload = {
            name: user.name,
            avatar_url: user.avatar_url || '',
            openId: user.openId || '',
            isAdmin: user.isAdmin,
            loginType: user.loginType || 'feishu',
            exp: Math.floor(Date.now() / 1000) + 86400, // 24h
        };
        const token = signJWT(payload, CFG.SESSION_SECRET);
        return `session=${token}; HttpOnly; Path=/; Max-Age=86400; SameSite=Lax; Secure`;
    }

    try {
        // ====== 飞书 OAuth 路由 ======
        if (path === '/auth/feishu/login') {
            const state = crypto.randomBytes(16).toString('hex');
            const statePayload = { state, exp: Math.floor(Date.now() / 1000) + 300 };
            const stateToken = signJWT(statePayload, CFG.SESSION_SECRET);
            const authUrl = 'https://open.feishu.cn/open-apis/authen/v1/authorize' +
                '?app_id=' + encodeURIComponent(CFG.FEISHU_APP_ID) +
                '&redirect_uri=' + encodeURIComponent(CFG.FEISHU_REDIRECT_URI) +
                '&state=' + encodeURIComponent(stateToken) +
                '&scope=';
            return redirectResponse(authUrl);
        }

        if (path === '/auth/feishu/callback') {
            const code = queryParams.code;
            const stateToken = queryParams.state;
            if (!code) return htmlResponse('<h2>登录失败</h2><p>缺少授权码</p>');
            if (stateToken) {
                const sp = verifyJWT(stateToken, CFG.SESSION_SECRET);
                if (!sp) return htmlResponse('<h2>登录失败</h2><p>授权已过期，请重新登录</p>');
            }
            try {
                const userInfo = await getOAuthUserInfo(code, CFG);
                const isAdminUser = CFG.ADMIN_FEISHU_IDS.includes(userInfo.open_id) || CFG.ADMIN_FEISHU_IDS.includes(userInfo.union_id);
                const user = {
                    name: userInfo.name, avatar_url: userInfo.avatar_url,
                    openId: userInfo.open_id, isAdmin: isAdminUser, loginType: 'feishu',
                };
                const cookie = setSessionCookie(user);
                return {
                    statusCode: 302,
                    headers: { 'Location': '/', 'Set-Cookie': cookie },
                    body: '',
                };
            } catch (e) {
                return htmlResponse(`<h2>登录失败</h2><p>${e.message}</p><p><a href="/">返回首页</a></p>`);
            }
        }

        if (path === '/auth/me') {
            const user = getCurrentUser();
            if (!user) return jsonResponse({ error: '未登录' }, 401);
            return jsonResponse({ user });
        }

        if (path === '/auth/logout' && method === 'POST') {
            return jsonResponse({ success: true }, 200, {
                'Set-Cookie': 'session=; HttpOnly; Path=/; Max-Age=0',
            });
        }

        if (path === '/auth/login' && method === 'POST') {
            if (body.password === (CFG.ADMIN_PASSWORD || '888888') && body.name) {
                const user = {
                    name: body.name.trim(), avatar_url: '',
                    openId: 'admin_' + body.name, isAdmin: true, loginType: 'password',
                };
                const cookie = setSessionCookie(user);
                return jsonResponse({ success: true, user }, 200, { 'Set-Cookie': cookie });
            }
            return jsonResponse({ error: '密码错误' }, 401);
        }

        // ====== 值班数据 API ======
        if (path.startsWith('/duty/') && method === 'GET') {
            const user = requireAuth();
            const month = path.replace('/duty/', '');
            const data = await getDutyData(month, user, CFG);
            return jsonResponse(data);
        }

        if (path === '/signup' && method === 'POST') {
            const user = requireAuth();
            const result = await doSignup(body.date, user.name, user, CFG);
            return jsonResponse(result);
        }

        if (path === '/cancel' && method === 'POST') {
            const user = requireAuth();
            const result = await doCancel(body.date, user.name, body.record_id, user, CFG);
            return jsonResponse(result);
        }

        // ====== 管理员 API ======
        if (path === '/admin/slots' && method === 'POST') {
            const user = requireAdmin();
            const result = await setSlots(body.date, body.slots, user, CFG);
            return jsonResponse(result);
        }

        if (path === '/admin/remove' && method === 'POST') {
            const user = requireAdmin();
            const result = await adminRemove(body.date, body.name, body.record_id, user, CFG);
            return jsonResponse(result);
        }

        if (path === '/admin/dates/add' && method === 'POST') {
            const user = requireAdmin();
            const result = await adminAddDate(body.month, body.date, body.slots, user, CFG);
            return jsonResponse(result);
        }

        if (path === '/admin/dates/remove' && method === 'POST') {
            const user = requireAdmin();
            const result = await adminRemoveDate(body.month, body.date, user, CFG);
            return jsonResponse(result);
        }

        if (path === '/admin/dates/regenerate' && method === 'POST') {
            const user = requireAdmin();
            const result = await adminRegenerate(body.month, user, CFG);
            return jsonResponse(result);
        }

        if (path === '/admin/config' && method === 'GET') {
            const user = requireAdmin();
            return jsonResponse({
                platformStartTime: CFG.PLATFORM_START_TIME,
                platformEndTime: CFG.PLATFORM_END_TIME,
                adminFeishuIds: CFG.ADMIN_FEISHU_IDS,
            });
        }

        if (path === '/admin/table-fields' && method === 'GET') {
            const user = requireAdmin();
            const token = await getTenantToken(CFG);
            const [signupFields, configFields] = await Promise.all([
                getTableFields(token, CFG.TABLE_SIGNUP_ID, CFG).catch(() => []),
                getTableFields(token, CFG.TABLE_CONFIG_ID, CFG).catch(() => []),
            ]);
            return jsonResponse({
                currentConfig: {
                    FIELD_DATE: CFG.FIELD_DATE, FIELD_NAME: CFG.FIELD_NAME,
                    FIELD_MONTH: CFG.FIELD_MONTH, FIELD_SIGNUP_TIME: CFG.FIELD_SIGNUP_TIME,
                    FIELD_SLOTS: CFG.FIELD_SLOTS,
                },
                signupTableFields: signupFields,
                configTableFields: configFields,
            });
        }

        if (path === '/config') {
            return jsonResponse({
                feishuAppId: CFG.FEISHU_APP_ID,
                hasAdminPassword: !!CFG.ADMIN_PASSWORD,
                platformStartTime: CFG.PLATFORM_START_TIME,
                platformEndTime: CFG.PLATFORM_END_TIME,
            });
        }

        return jsonResponse({ error: 'Not Found' }, 404);
    } catch (e) {
        if (e.message === 'UNAUTHORIZED') return jsonResponse({ error: '请先登录' }, 401);
        if (e.message === '权限不足') return jsonResponse({ error: e.message }, 403);
        console.error('[API Error]', e.message);
        return jsonResponse({ error: e.message || '服务器错误' }, 500);
    }
};