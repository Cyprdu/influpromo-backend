// server.js - Backend complet pour InfluPromo
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const { OAuth2Client } = require('google-auth-library');
require('dotenv').config();

const app = express();
const port = process.env.PORT || 3001;

// Configuration PostgreSQL
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

// Configuration Google OAuth
const googleClient = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);

// Middleware
app.use(cors());
app.use(express.json());

// Middleware d'authentification
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.sendStatus(401);

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.sendStatus(403);
    req.user = user;
    next();
  });
};

// ==================== ROUTES AUTH ====================

// Inscription avec email
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password } = req.body;

    // Vérifier si l'email existe déjà
    const userExists = await pool.query(
      'SELECT * FROM users WHERE email = $1',
      [email]
    );

    if (userExists.rows.length > 0) {
      return res.status(400).json({ error: 'Email déjà utilisé' });
    }

    // Hasher le mot de passe
    const hashedPassword = await bcrypt.hash(password, 10);

    // Créer l'utilisateur
    const result = await pool.query(
      'INSERT INTO users (name, email, password) VALUES ($1, $2, $3) RETURNING id, name, email, created_at',
      [name, email, hashedPassword]
    );

    const user = result.rows[0];

    // Générer le token JWT
    const token = jwt.sign(
      { id: user.id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({ user, token });
  } catch (error) {
    console.error('Erreur inscription:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Connexion avec email
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    // Trouver l'utilisateur
    const result = await pool.query(
      'SELECT * FROM users WHERE email = $1',
      [email]
    );

    if (result.rows.length === 0) {
      return res.status(400).json({ error: 'Email ou mot de passe incorrect' });
    }

    const user = result.rows[0];

    // Vérifier le mot de passe
    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      return res.status(400).json({ error: 'Email ou mot de passe incorrect' });
    }

    // Générer le token JWT
    const token = jwt.sign(
      { id: user.id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );

    const { password: _, ...userWithoutPassword } = user;
    res.json({ user: userWithoutPassword, token });
  } catch (error) {
    console.error('Erreur connexion:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Connexion avec Google
app.post('/api/auth/google', async (req, res) => {
  try {
    const { token } = req.body;

    // Vérifier le token Google
    const ticket = await googleClient.verifyIdToken({
      idToken: token,
      audience: process.env.GOOGLE_CLIENT_ID
    });

    const payload = ticket.getPayload();
    const { email, name, picture } = payload;

    // Chercher ou créer l'utilisateur
    let result = await pool.query(
      'SELECT * FROM users WHERE email = $1',
      [email]
    );

    let user;
    if (result.rows.length === 0) {
      // Créer l'utilisateur
      result = await pool.query(
        'INSERT INTO users (name, email, google_id, avatar) VALUES ($1, $2, $3, $4) RETURNING *',
        [name, email, payload.sub, picture]
      );
      user = result.rows[0];
    } else {
      user = result.rows[0];
    }

    // Générer le token JWT
    const jwtToken = jwt.sign(
      { id: user.id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );

    const { password: _, ...userWithoutPassword } = user;
    res.json({ user: userWithoutPassword, token: jwtToken });
  } catch (error) {
    console.error('Erreur Google Auth:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// ==================== ROUTES PROMOS ====================

// Récupérer tous les codes promo (non expirés)
app.get('/api/promos', async (req, res) => {
  try {
    const { brand, influencer, search } = req.query;
    const isAuthenticated = req.headers.authorization;

    let query = `
      SELECT p.*, u.name as added_by_name 
      FROM promos p 
      LEFT JOIN users u ON p.added_by = u.id 
      WHERE p.expires_at >= CURRENT_DATE
    `;
    const params = [];

    // Masquer les exclusivités si non authentifié
    if (!isAuthenticated) {
      query += ' AND p.is_exclusive = false';
    }

    if (brand) {
      params.push(brand);
      query += ` AND p.brand = $${params.length}`;
    }

    if (influencer) {
      params.push(influencer);
      query += ` AND p.influencer = $${params.length}`;
    }

    if (search) {
      params.push(`%${search}%`);
      query += ` AND (
        p.code ILIKE $${params.length} OR 
        p.brand ILIKE $${params.length} OR 
        p.influencer ILIKE $${params.length}
      )`;
    }

    query += ' ORDER BY p.created_at DESC';

    const result = await pool.query(query, params);
    res.json(result.rows);
  } catch (error) {
    console.error('Erreur récupération promos:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Récupérer un code promo spécifique
app.get('/api/promos/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const result = await pool.query(
      'SELECT p.*, u.name as added_by_name FROM promos p LEFT JOIN users u ON p.added_by = u.id WHERE p.id = $1',
      [id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Code promo non trouvé' });
    }

    res.json(result.rows[0]);
  } catch (error) {
    console.error('Erreur récupération promo:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Ajouter un code promo (authentifié)
app.post('/api/promos', authenticateToken, async (req, res) => {
  try {
    const { code, brand, influencer, discount, description, expiresAt } = req.body;
    const userId = req.user.id;

    const result = await pool.query(
      `INSERT INTO promos (code, brand, influencer, discount, description, expires_at, added_by) 
       VALUES ($1, $2, $3, $4, $5, $6, $7) 
       RETURNING *`,
      [code, brand, influencer, discount, description, expiresAt, userId]
    );

    res.status(201).json(result.rows[0]);
  } catch (error) {
    console.error('Erreur ajout promo:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Récupérer les marques uniques
app.get('/api/brands', async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT DISTINCT brand FROM promos WHERE expires_at >= CURRENT_DATE ORDER BY brand'
    );
    res.json(result.rows.map(r => r.brand));
  } catch (error) {
    console.error('Erreur récupération marques:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Récupérer les influenceurs uniques
app.get('/api/influencers', async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT DISTINCT influencer FROM promos WHERE expires_at >= CURRENT_DATE ORDER BY influencer'
    );
    res.json(result.rows.map(r => r.influencer));
  } catch (error) {
    console.error('Erreur récupération influenceurs:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// ==================== ROUTES EXCLUSIVITÉS ====================

// Récupérer les codes exclusifs (authentifié)
app.get('/api/promos/exclusive', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT p.*, u.name as added_by_name 
       FROM promos p 
       LEFT JOIN users u ON p.added_by = u.id 
       WHERE p.is_exclusive = true AND p.expires_at >= CURRENT_DATE 
       ORDER BY p.created_at DESC`
    );
    res.json(result.rows);
  } catch (error) {
    console.error('Erreur récupération exclusivités:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Route de santé
app.get('/health', (req, res) => {
  res.json({ status: 'OK', timestamp: new Date().toISOString() });
});

// Démarrer le serveur
app.listen(port, () => {
  console.log(`🚀 Serveur démarré sur le port ${port}`);
});