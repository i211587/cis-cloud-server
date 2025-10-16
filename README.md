# CIS Cloud ML Server

Cryptojacking detection ML server for browser extension.

## Features
- Real-time anomaly detection using RNN model
- Threat signature creation and storage
- Browser traffic correlation
- Automatic threat blocking

## API Endpoints
- `POST /detect` - Main anomaly detection
- `GET /signatures` - Get threat signatures
- `POST /correlate` - Correlate detection with traffic
- `GET /health` - Health check

## Deployment
This app is deployed on Railway and automatically starts with gunicorn.
