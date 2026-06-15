require('dotenv').config();
const express = require('express');
const axios = require('axios');
const fs = require('fs');
const path = require('path');

const app = express();
app.use(express.json());

const {
  CLIENT_ID,
  CLIENT_SECRET,
  REDIRECT_URI,
  PORT = 3000,
} = process.env;

const TOKEN_FILE = path.join(__dirname, '.tokens.json');

function saveTokens(tokens) {
  fs.writeFileSync(TOKEN_FILE, JSON.stringify(tokens, null, 2));
}

function loadTokens() {
  try {
    if (fs.existsSync(TOKEN_FILE)) return JSON.parse(fs.readFileSync(TOKEN_FILE));
  } catch {}
  return {};
}

let tokenStore = loadTokens();

// ─── OAuth 2.0 ────────────────────────────────────────────────────────────────

// Step 1: Redirect user to Xero login
app.get('/auth', (req, res) => {
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    scope: 'openid profile email accounting.settings accounting.settings.read accounting.invoices offline_access',
    state: 'random_state_string', // use a real random value + verify in production
  });

  res.redirect(`https://login.xero.com/identity/connect/authorize?${params}`);
});

// Step 2: Xero redirects here with ?code=...
app.get('/callback', async (req, res) => {
  const { code } = req.query;

  if (!code) {
    return res.status(400).json({ error: 'Authorization code not received from Xero.' });
  }

  try {
    // Exchange code for access + refresh tokens
    const tokenRes = await axios.post(
      'https://identity.xero.com/connect/token',
      new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: REDIRECT_URI,
      }),
      {
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        auth: { username: CLIENT_ID, password: CLIENT_SECRET },
      }
    );

    tokenStore = tokenRes.data;

    const connectionsRes = await axios.get('https://api.xero.com/connections', {
      headers: { Authorization: `Bearer ${tokenStore.access_token}` },
    });

    tokenStore.tenantId = connectionsRes.data[0]?.tenantId;
    saveTokens(tokenStore);

    res.json({
      message: 'Authentication successful.',
      tenant: connectionsRes.data[0]?.tenantName,
      hint: 'Visit /inventory to retrieve inventory items.',
    });
  } catch (err) {
    res.status(500).json({ error: err.response?.data || err.message });
  }
});

// ─── Refresh token helper ──────────────────────────────────────────────────────

async function refreshAccessToken() {
  const tokenRes = await axios.post(
    'https://identity.xero.com/connect/token',
    new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: tokenStore.refresh_token,
    }),
    {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      auth: { username: CLIENT_ID, password: CLIENT_SECRET },
    }
  );

  tokenStore = { ...tokenStore, ...tokenRes.data };
  saveTokens(tokenStore);
  return tokenStore.access_token;
}

// ─── Inventory ────────────────────────────────────────────────────────────────

// Step 3: Fetch inventory items
app.get('/inventory', async (req, res) => {
  if (!tokenStore.access_token) {
    return res.status(401).json({ error: 'Unauthorized. Please authenticate via /auth.' });
  }

  try {
    let accessToken = tokenStore.access_token;

    const fetchItems = (token) =>
      axios.get('https://api.xero.com/api.xro/2.0/Items', {
        headers: {
          Authorization: `Bearer ${token}`,
          'Xero-Tenant-Id': tokenStore.tenantId,
          Accept: 'application/json',
        },
      });

    let itemsRes;
    try {
      itemsRes = await fetchItems(accessToken);
    } catch (err) {
      // Token expired — refresh and retry once
      if (err.response?.status === 401 && tokenStore.refresh_token) {
        accessToken = await refreshAccessToken();
        itemsRes = await fetchItems(accessToken);
      } else {
        throw err;
      }
    }

    const items = itemsRes.data.Items || [];

    res.json({
      total: items.length,
      items: items.map((item) => ({
        itemId: item.ItemID,
        code: item.Code,
        name: item.Name,
        description: item.Description,
        isSold: item.IsSold,
        isPurchased: item.IsPurchased,
        isTracked: item.IsTrackedAsInventory,
        quantityOnHand: item.QuantityOnHand,
        totalCostPool: item.TotalCostPool,
        salesPrice: item.SalesDetails?.UnitPrice,
        purchasePrice: item.PurchaseDetails?.UnitPrice,
      })),
    });
  } catch (err) {
    res.status(500).json({ error: err.response?.data || err.message });
  }
});

// ─── Xero API helper ──────────────────────────────────────────────────────────

async function xeroRequest(method, path, data) {
  let token = tokenStore.access_token;

  const makeReq = (t) =>
    axios({ method, url: `https://api.xero.com/api.xro/2.0${path}`, data,
      headers: { Authorization: `Bearer ${t}`, 'Xero-Tenant-Id': tokenStore.tenantId,
        'Content-Type': 'application/json', Accept: 'application/json' } });

  try {
    return await makeReq(token);
  } catch (err) {
    if (err.response?.status === 401 && tokenStore.refresh_token) {
      token = await refreshAccessToken();
      return makeReq(token);
    }
    throw err;
  }
}

// ─── Add inventory item ────────────────────────────────────────────────────────

// POST /inventory/add
// Body: { code, name, description, salesPrice, purchasePrice }
app.post('/inventory/add', async (req, res) => {
  if (!tokenStore.access_token)
    return res.status(401).json({ error: 'Unauthorized. Please authenticate via /auth.' });

  const { code, name, description = '', salesPrice = 0, purchasePrice = 0 } = req.body;

  if (!code || !name)
    return res.status(400).json({ error: 'Fields "code" and "name" are required.' });

  try {
    const payload = {
      Items: [{
        Code: code,
        Name: name,
        Description: description,
        IsSold: true,
        IsPurchased: true,
        SalesDetails: { UnitPrice: salesPrice },
        PurchaseDetails: { UnitPrice: purchasePrice },
      }],
    };

    const result = await xeroRequest('POST', '/Items', payload);
    const item = result.data.Items?.[0];

    res.json({
      message: 'Item created successfully.',
      itemId: item.ItemID,
      code: item.Code,
      name: item.Name,
    });
  } catch (err) {
    res.status(500).json({ error: err.response?.data || err.message });
  }
});

// ─── Update inventory item ─────────────────────────────────────────────────────

// PUT /inventory/update/:itemCode
// Body: { name, description, salesPrice, purchasePrice }
app.put('/inventory/update/:itemCode', async (req, res) => {
  if (!tokenStore.access_token)
    return res.status(401).json({ error: 'Unauthorized. Please authenticate via /auth.' });

  const { itemCode } = req.params;
  const { name, description, salesPrice, purchasePrice } = req.body;

  try {
    const payload = { Items: [{ Code: itemCode }] };
    if (name)          payload.Items[0].Name = name;
    if (description)   payload.Items[0].Description = description;
    if (salesPrice !== undefined)    payload.Items[0].SalesDetails = { UnitPrice: salesPrice };
    if (purchasePrice !== undefined) payload.Items[0].PurchaseDetails = { UnitPrice: purchasePrice };

    const result = await xeroRequest('POST', `/Items/${itemCode}`, payload);
    const item = result.data.Items?.[0];

    res.json({
      message: 'Item updated successfully.',
      itemId: item.ItemID,
      code: item.Code,
      name: item.Name,
      salesPrice: item.SalesDetails?.UnitPrice,
      purchasePrice: item.PurchaseDetails?.UnitPrice,
    });
  } catch (err) {
    res.status(500).json({ error: err.response?.data || err.message });
  }
});

// ─── Adjust inventory quantity ────────────────────────────────────────────────

// POST /inventory/adjust/:itemCode
// Body: { quantity: 10, unitCost: 400 }
// Creates a purchase bill in Xero which increases the quantity on hand
app.post('/inventory/adjust/:itemCode', async (req, res) => {
  if (!tokenStore.access_token)
    return res.status(401).json({ error: 'Unauthorized. Please authenticate via /auth.' });

  const { itemCode } = req.params;
  const { quantity, unitCost } = req.body;

  if (!quantity || !unitCost)
    return res.status(400).json({ error: 'Fields "quantity" and "unitCost" are required.' });

  if (quantity <= 0)
    return res.status(400).json({ error: '"quantity" must be greater than 0.' });

  try {
    const today = new Date().toISOString().split('T')[0];
    const payload = {
      Invoices: [{
        Type: 'ACCPAY',
        Contact: { Name: 'Inventory Adjustment' },
        LineAmountTypes: 'Exclusive',
        Status: 'AUTHORISED',
        Date: today,
        DueDate: today,
        LineItems: [{
          ItemCode: itemCode,
          Description: `Stock adjustment — ${itemCode}`,
          Quantity: quantity,
          UnitAmount: unitCost,
        }],
      }],
    };

    const result = await xeroRequest('POST', '/Invoices', payload);
    const invoice = result.data.Invoices?.[0];

    // Fetch updated quantity
    const itemRes = await xeroRequest('GET', `/Items/${itemCode}`);
    const item = itemRes.data.Items?.[0];

    res.json({
      message: 'Inventory quantity adjusted successfully.',
      adjustmentId: invoice.InvoiceID,
      itemCode,
      quantityAdded: quantity,
      quantityOnHand: item?.QuantityOnHand ?? 'N/A',
      totalValue: item?.TotalCostPool ?? 'N/A',
    });
  } catch (err) {
    res.status(500).json({ error: err.response?.data || err.message });
  }
});

// ─── Start ────────────────────────────────────────────────────────────────────

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
  console.log(`Step 1 → http://localhost:${PORT}/auth`);
  console.log(`Step 2 → Xero redirects to /callback automatically`);
  console.log(`Step 3 → http://localhost:${PORT}/inventory`);
});
