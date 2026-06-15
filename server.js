require('dotenv').config();
const express = require('express');
const axios = require('axios');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

const XERO_CLIENT_ID = process.env.XERO_CLIENT_ID;
const XERO_CLIENT_SECRET = process.env.XERO_CLIENT_SECRET;
const XERO_REDIRECT_URI = process.env.XERO_REDIRECT_URI || 'http://localhost:3000/callback';
const SHOPIFY_CLIENT_ID = process.env.SHOPIFY_CLIENT_ID;
const SHOPIFY_CLIENT_SECRET = process.env.SHOPIFY_CLIENT_SECRET;
const SHOPIFY_STORE = process.env.SHOPIFY_STORE;
const SHOPIFY_REDIRECT_URI = process.env.SHOPIFY_REDIRECT_URI || 'http://localhost:3000/auth/shopify/callback';

// ─── SSE broadcast ────────────────────────────────────────────────────────────
const sseClients = new Set();
function broadcast(event) {
  const msg = `data: ${JSON.stringify({ ...event, time: new Date().toISOString() })}\n\n`;
  sseClients.forEach(r => r.write(msg));
}

// ─── Token persistence ────────────────────────────────────────────────────────
const TOKEN_FILE = path.join(__dirname, 'tokens.json');
function saveTokens(t) { fs.writeFileSync(TOKEN_FILE, JSON.stringify(t, null, 2)); }
function loadTokens() {
  try {
    if (!fs.existsSync(TOKEN_FILE)) return {};
    const data = JSON.parse(fs.readFileSync(TOKEN_FILE));
    // Migrate old flat Xero-only format to nested format
    if (data.access_token && !data.xero) return { xero: data };
    return data;
  } catch { return {}; }
}
let store = loadTokens();

// ─── Middleware ───────────────────────────────────────────────────────────────
app.use(express.static(path.join(__dirname, 'public')));
app.use('/webhook', express.raw({ type: 'application/json' })); // raw body for HMAC verification
app.use(express.json());

// ─── SSE endpoint ─────────────────────────────────────────────────────────────
app.get('/events', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();
  sseClients.add(res);
  req.on('close', () => sseClients.delete(res));
});

// ─── XERO OAuth ───────────────────────────────────────────────────────────────
app.get('/auth/xero', (req, res) => {
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: XERO_CLIENT_ID,
    redirect_uri: XERO_REDIRECT_URI,
    scope: 'openid profile email accounting.settings accounting.settings.read accounting.invoices offline_access',
    state: 'xero_' + crypto.randomBytes(8).toString('hex'),
  });
  res.redirect(`https://login.xero.com/identity/connect/authorize?${params}`);
});

app.get('/callback', async (req, res) => {
  const { code } = req.query;
  if (!code) return res.status(400).send('No authorization code');
  try {
    const tkn = await axios.post(
      'https://identity.xero.com/connect/token',
      new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: XERO_REDIRECT_URI }),
      { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, auth: { username: XERO_CLIENT_ID, password: XERO_CLIENT_SECRET } }
    );
    const conn = await axios.get('https://api.xero.com/connections', {
      headers: { Authorization: `Bearer ${tkn.data.access_token}` },
    });
    store.xero = { ...tkn.data, tenantId: conn.data[0]?.tenantId };
    saveTokens(store);
    broadcast({ type: 'xero_connected', message: `Xero connected: ${conn.data[0]?.tenantName}` });
    res.redirect('/?status=xero_connected');
  } catch (err) {
    res.status(500).json({ error: err.response?.data || err.message });
  }
});

// ─── SHOPIFY OAuth ────────────────────────────────────────────────────────────
app.get('/auth/shopify', (req, res) => {
  const params = new URLSearchParams({
    client_id: SHOPIFY_CLIENT_ID,
    scope: 'read_products,write_products,read_inventory,write_inventory,read_orders',
    redirect_uri: SHOPIFY_REDIRECT_URI,
    state: 'shopify_' + crypto.randomBytes(8).toString('hex'),
  });
  res.redirect(`https://${SHOPIFY_STORE}/admin/oauth/authorize?${params}`);
});

app.get('/auth/shopify/callback', async (req, res) => {
  const { code } = req.query;
  if (!code) return res.status(400).send('No authorization code');
  try {
    const tkn = await axios.post(`https://${SHOPIFY_STORE}/admin/oauth/access_token`, {
      client_id: SHOPIFY_CLIENT_ID,
      client_secret: SHOPIFY_CLIENT_SECRET,
      code,
    });
    store.shopify = { access_token: tkn.data.access_token };
    saveTokens(store);
    broadcast({ type: 'shopify_connected', message: 'Shopify store connected successfully' });
    res.redirect('/?status=shopify_connected');
  } catch (err) {
    res.status(500).json({ error: err.response?.data || err.message });
  }
});

// ─── Xero API helper ──────────────────────────────────────────────────────────
async function refreshXero() {
  const r = await axios.post(
    'https://identity.xero.com/connect/token',
    new URLSearchParams({ grant_type: 'refresh_token', refresh_token: store.xero.refresh_token }),
    { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, auth: { username: XERO_CLIENT_ID, password: XERO_CLIENT_SECRET } }
  );
  store.xero = { ...store.xero, ...r.data };
  saveTokens(store);
  return store.xero.access_token;
}

async function xeroReq(method, endpoint, data) {
  let token = store.xero?.access_token;
  const call = (t) => axios({
    method,
    url: `https://api.xero.com/api.xro/2.0${endpoint}`,
    data,
    headers: {
      Authorization: `Bearer ${t}`,
      'Xero-Tenant-Id': store.xero?.tenantId,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
  });
  try { return await call(token); }
  catch (err) {
    if (err.response?.status === 401 && store.xero?.refresh_token) {
      token = await refreshXero();
      return call(token);
    }
    throw err;
  }
}

// ─── Shopify API helper ───────────────────────────────────────────────────────
function shopifyReq(method, endpoint, data) {
  // Prefer direct Custom App token from .env over OAuth token
  const token = process.env.SHOPIFY_ACCESS_TOKEN || store.shopify?.access_token;
  return axios({
    method,
    url: `https://${SHOPIFY_STORE}/admin/api/2024-04${endpoint}`,
    data,
    headers: {
      'X-Shopify-Access-Token': token,
      'Content-Type': 'application/json',
    },
  });
}

// ─── API: Status ──────────────────────────────────────────────────────────────
app.get('/api/status', (req, res) => {
  const shopifyReady = !!(process.env.SHOPIFY_ACCESS_TOKEN || store.shopify?.access_token);
  res.json({ xero: !!store.xero?.access_token, shopify: shopifyReady });
});

// ─── API: Xero Inventory ──────────────────────────────────────────────────────
app.get('/api/inventory', async (req, res) => {
  if (!store.xero?.access_token) return res.status(401).json({ error: 'Xero not connected' });
  try {
    const r = await xeroReq('GET', '/Items');
    res.json((r.data.Items || []).map(i => ({
      itemId: i.ItemID,
      code: i.Code,
      name: i.Name,
      quantity: i.QuantityOnHand ?? 0,
      price: i.SalesDetails?.UnitPrice ?? 0,
      isTracked: i.IsTrackedAsInventory,
    })));
  } catch (err) {
    res.status(500).json({ error: err.response?.data || err.message });
  }
});

// ─── PART 1: Place real Shopify Order + Create Xero Invoice ──────────────────
app.post('/simulate/shopify-order', async (req, res) => {
  if (!store.xero?.access_token) return res.status(401).json({ error: 'Xero not connected' });

  const { customerName = 'Demo Customer', items = [] } = req.body;
  if (!items.length) return res.status(400).json({ error: 'Provide at least one item' });

  const firstName = customerName.split(' ')[0] || customerName;
  const lastName  = customerName.split(' ').slice(1).join(' ') || 'Customer';
  const item      = items[0];

  broadcast({ type: 'order_received', message: `Placing Shopify order for "${customerName}"...` });

  let shopifyOrderNumber = null;

  // ── Step 1: Create real Shopify order ──────────────────────────────────────
  try {
    const productsRes = await shopifyReq('GET', '/products.json?limit=250');
    const variant = productsRes.data.products
      .flatMap(p => p.variants)
      .find(v => v.sku === item.itemCode);

    if (!variant) throw new Error(`No Shopify product found with SKU "${item.itemCode}". Run Import first.`);

    const orderRes = await shopifyReq('POST', '/orders.json', {
      order: {
        line_items: [{ variant_id: variant.id, quantity: item.quantity }],
        customer: { first_name: firstName, last_name: lastName },
        financial_status: 'paid',
        send_receipt: false,
        send_fulfillment_receipt: false,
      },
    });

    shopifyOrderNumber = orderRes.data.order?.order_number;
    broadcast({ type: 'order_received', message: `Shopify order #${shopifyOrderNumber} created successfully!` });

  } catch (shopifyErr) {
    const msg = shopifyErr.response?.data?.errors || shopifyErr.message;
    broadcast({ type: 'error', message: `Shopify order failed: ${JSON.stringify(msg)}` });
    return res.status(500).json({ error: msg });
  }

  // ── Step 2: Create Xero invoice ────────────────────────────────────────────
  try {
    const today = new Date().toISOString().split('T')[0];
    const result = await xeroReq('POST', '/Invoices', {
      Invoices: [{
        Type: 'ACCREC',
        Contact: { Name: customerName },
        LineAmountTypes: 'Exclusive',
        Status: 'AUTHORISED',
        Date: today, DueDate: today,
        LineItems: items.map(i => ({
          ItemCode: i.itemCode,
          Description: `Shopify order #${shopifyOrderNumber} — ${i.itemCode}`,
          Quantity: i.quantity,
          UnitAmount: i.unitPrice,
        })),
      }],
    });

    const invoice = result.data.Invoices?.[0];
    broadcast({ type: 'invoice_created', message: `Xero invoice ${invoice.InvoiceNumber} created — Total: $${invoice.Total}` });

    // ── Step 3: Fetch updated Xero quantities ──────────────────────────────
    const updated = await Promise.all(
      items.map(i => xeroReq('GET', `/Items/${i.itemCode}`).then(r => r.data.Items?.[0]).catch(() => null))
    );
    const inventoryUpdate = updated.filter(Boolean).map(i => ({ code: i.Code, name: i.Name, quantity: i.QuantityOnHand }));
    broadcast({ type: 'inventory_reduced', message: 'Xero inventory reduced automatically', items: inventoryUpdate });

    res.json({
      success: true,
      shopifyOrderNumber,
      invoiceNumber: invoice.InvoiceNumber,
      total: invoice.Total,
      updatedInventory: inventoryUpdate,
    });

  } catch (err) {
    const msg = err.response?.data?.Elements?.[0]?.ValidationErrors?.[0]?.Message
      || err.response?.data?.Message || err.message;
    broadcast({ type: 'error', message: `Xero invoice failed: ${msg}` });
    res.status(500).json({ error: err.response?.data || err.message });
  }
});

// ─── Real Shopify webhook (orders/create) ────────────────────────────────────
app.post('/webhook/shopify/orders', (req, res) => {
  const hmac = req.headers['x-shopify-hmac-sha256'];
  const hash = crypto.createHmac('sha256', SHOPIFY_CLIENT_SECRET).update(req.body).digest('base64');
  if (hash !== hmac) return res.status(401).send('Unauthorized');
  res.status(200).send('OK');
  handleShopifyOrder(JSON.parse(req.body)).catch(err =>
    broadcast({ type: 'error', message: `Webhook error: ${err.message}` })
  );
});

async function handleShopifyOrder(order) {
  if (!store.xero?.access_token) return;
  broadcast({ type: 'order_received', message: `Real Shopify order #${order.order_number} received` });
  const today = new Date().toISOString().split('T')[0];
  const lineItems = order.line_items
    .filter(i => i.sku)
    .map(i => ({ ItemCode: i.sku, Description: i.title, Quantity: i.quantity, UnitAmount: parseFloat(i.price) }));
  if (!lineItems.length) return;
  const r = await xeroReq('POST', '/Invoices', {
    Invoices: [{
      Type: 'ACCREC',
      Contact: { Name: `${order.customer?.first_name || ''} ${order.customer?.last_name || ''}`.trim() || 'Shopify Customer' },
      LineAmountTypes: 'Exclusive',
      Status: 'AUTHORISED',
      Date: today,
      DueDate: today,
      LineItems: lineItems,
    }],
  });
  const inv = r.data.Invoices?.[0];
  broadcast({ type: 'invoice_created', message: `Invoice ${inv.InvoiceNumber} created for Shopify order #${order.order_number}` });
}

// ─── Import Xero products → Shopify ──────────────────────────────────────────
app.post('/import-products', async (req, res) => {
  if (!store.xero?.access_token) return res.status(401).json({ error: 'Xero not connected' });

  broadcast({ type: 'sync_started', message: 'Importing Xero products → Shopify...' });

  try {
    const itemsRes = await xeroReq('GET', '/Items');
    const xeroItems = itemsRes.data.Items || [];

    if (!xeroItems.length) return res.json({ success: true, imported: 0, message: 'No items in Xero' });

    // Fetch existing Shopify products to skip duplicates
    const existingRes = await shopifyReq('GET', '/products.json?limit=250');
    const existingSkus = new Set(
      existingRes.data.products.flatMap(p => p.variants.map(v => v.sku))
    );

    const results = [];
    for (const item of xeroItems) {
      if (existingSkus.has(item.Code)) {
        broadcast({ type: 'item_synced', message: `"${item.Name}" already exists in Shopify — skipped` });
        results.push({ code: item.Code, name: item.Name, status: 'skipped' });
        continue;
      }

      const productPayload = {
        product: {
          title: item.Name,
          body_html: item.Description || '',
          vendor: 'Xero Import',
          product_type: 'Imported',
          status: 'active',
          variants: [{
            sku: item.Code,
            price: (item.SalesDetails?.UnitPrice || 0).toFixed(2),
            inventory_management: 'shopify',
            inventory_policy: 'deny',
          }],
        },
      };

      const created = await shopifyReq('POST', '/products.json', productPayload);
      const product = created.data.product;

      broadcast({ type: 'invoice_created', message: `"${item.Name}" (SKU: ${item.Code}) created in Shopify` });
      results.push({ code: item.Code, name: item.Name, shopifyId: product.id, status: 'imported' });
    }

    const imported = results.filter(r => r.status === 'imported').length;
    const skipped = results.filter(r => r.status === 'skipped').length;
    broadcast({ type: 'sync_complete', message: `Import done — ${imported} created, ${skipped} already existed` });

    res.json({ success: true, imported, skipped, results });
  } catch (err) {
    const msg = err.response?.data?.errors || err.message;
    broadcast({ type: 'error', message: `Import failed: ${JSON.stringify(msg)}` });
    res.status(500).json({ error: err.response?.data || err.message });
  }
});

// ─── PART 2: Sync Xero Inventory → Shopify ───────────────────────────────────
// POST /sync-inventory
app.post('/sync-inventory', async (req, res) => {
  if (!store.xero?.access_token) return res.status(401).json({ error: 'Xero not connected' });
  if (!store.shopify?.access_token) return res.status(401).json({ error: 'Shopify not connected' });

  broadcast({ type: 'sync_started', message: 'Syncing inventory: Xero → Shopify...' });

  try {
    const [itemsRes, productsRes, locationsRes] = await Promise.all([
      xeroReq('GET', '/Items'),
      shopifyReq('GET', '/products.json?limit=250'),
      shopifyReq('GET', '/locations.json'),
    ]);

    const xeroItems = (itemsRes.data.Items || []).filter(i => i.IsTrackedAsInventory);
    const allVariants = productsRes.data.products.flatMap(p =>
      p.variants.map(v => ({ ...v, productTitle: p.title }))
    );
    const locationId = locationsRes.data.locations[0]?.id;

    if (!locationId) throw new Error('No Shopify location found');

    const results = [];
    for (const item of xeroItems) {
      const variant = allVariants.find(v => v.sku === item.Code);
      if (!variant) {
        results.push({ code: item.Code, name: item.Name, status: 'no_match' });
        continue;
      }
      const qty = Math.max(0, Math.round(item.QuantityOnHand || 0));
      await shopifyReq('POST', '/inventory_levels/set.json', {
        location_id: locationId,
        inventory_item_id: variant.inventory_item_id,
        available: qty,
      });
      broadcast({ type: 'item_synced', message: `"${item.Name}" → Shopify qty set to ${qty}` });
      results.push({ code: item.Code, name: item.Name, xeroQty: item.QuantityOnHand, shopifyQty: qty, status: 'synced' });
    }

    const synced = results.filter(r => r.status === 'synced').length;
    const noMatch = results.filter(r => r.status === 'no_match').length;
    broadcast({ type: 'sync_complete', message: `Sync complete — ${synced} item(s) updated in Shopify${noMatch ? `, ${noMatch} no SKU match` : ''}` });

    res.json({ success: true, synced, noMatch, results });
  } catch (err) {
    const msg = err.response?.data?.errors || err.message;
    broadcast({ type: 'error', message: `Sync failed: ${msg}` });
    res.status(500).json({ error: err.response?.data || err.message });
  }
});

// ─── Start ────────────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`\nXeroBridge running → http://localhost:${PORT}`);
  console.log(`  Connect Xero    → http://localhost:${PORT}/auth/xero`);
  console.log(`  Connect Shopify → http://localhost:${PORT}/auth/shopify`);
  console.log(`  Dashboard       → http://localhost:${PORT}/\n`);
});
