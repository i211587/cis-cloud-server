from flask import Flask, request, jsonify
from flask_cors import CORS
import tensorflow as tf
import numpy as np
import pandas as pd
import json
import sqlite3
import hashlib
from datetime import datetime, timedelta
import logging
from sklearn.preprocessing import RobustScaler
import joblib
import os

app = Flask(__name__)
CORS(app)

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class CloudMLServer:
    def __init__(self):
        self.model = None
        self.scaler = None
        self.feature_columns = None
        self.sequence_length = 5
        self.db_path = 'threat_signatures.db'
        self.init_database()
        self.load_model()
    
    def init_database(self):
        """Initialize SQLite database for threat signatures"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS threat_signatures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                signature_hash TEXT UNIQUE,
                pattern_data TEXT,
                detection_timestamp DATETIME,
                confidence_score REAL,
                threat_type TEXT DEFAULT 'cryptojacking',
                status TEXT DEFAULT 'active',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS detection_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_id TEXT,
                detection_timestamp DATETIME,
                signature_hash TEXT,
                confidence_score REAL,
                system_metrics TEXT,
                browser_tab_info TEXT,
                FOREIGN KEY (signature_hash) REFERENCES threat_signatures (signature_hash)
            )
        ''')
        
        conn.commit()
        conn.close()
        logger.info("Database initialized successfully")
    
    def load_model(self):
        """Load the trained ML model and scaler"""
        try:
            # Load model
            self.model = tf.keras.models.load_model('model/best_improved_model.h5')
            
            # Load scaler
            self.scaler = joblib.load('model/scaler_improved.pkl')
            
            # Load feature columns
            with open('model/features.json', 'r') as f:
                self.feature_columns = json.load(f)
            
            logger.info("Model loaded successfully")
        except Exception as e:
            logger.error(f"Error loading model: {e}")
            raise
    
    def preprocess_data(self, metrics_data):
        """Preprocess incoming metrics data"""
        try:
            # Convert to DataFrame
            df = pd.DataFrame([metrics_data])
            
            # Ensure all required features are present
            for feature in self.feature_columns:
                if feature not in df.columns:
                    df[feature] = 0  # Default value for missing features
            
            # Select only the features used in training
            df = df[self.feature_columns]
            
            # Scale the data
            scaled_data = self.scaler.transform(df)
            
            # Create sequence (for RNN model)
            if len(scaled_data) >= self.sequence_length:
                sequence = scaled_data[-self.sequence_length:].reshape(1, self.sequence_length, -1)
            else:
                # Pad with zeros if not enough data
                padded = np.zeros((self.sequence_length, len(self.feature_columns)))
                padded[-len(scaled_data):] = scaled_data
                sequence = padded.reshape(1, self.sequence_length, -1)
            
            return sequence
        except Exception as e:
            logger.error(f"Error preprocessing data: {e}")
            raise
    
    def detect_anomaly(self, metrics_data):
        """Detect anomaly using the ML model"""
        try:
            # Preprocess data
            sequence = self.preprocess_data(metrics_data)
            
            # Make prediction
            prediction = self.model.predict(sequence, verbose=0)
            confidence = float(prediction[0][0])
            
            # Determine if anomaly (threshold can be adjusted)
            is_anomaly = confidence > 0.5
            
            return {
                'is_anomaly': is_anomaly,
                'confidence': confidence,
                'prediction': 'anomaly' if is_anomaly else 'normal'
            }
        except Exception as e:
            logger.error(f"Error in anomaly detection: {e}")
            return {'error': str(e)}
    
    def create_threat_signature(self, metrics_data, confidence):
        """Create a threat signature from detected anomaly"""
        try:
            # Create signature hash from metrics pattern
            signature_data = json.dumps(metrics_data, sort_keys=True)
            signature_hash = hashlib.sha256(signature_data.encode()).hexdigest()
            
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Check if signature already exists
            cursor.execute('SELECT id FROM threat_signatures WHERE signature_hash = ?', (signature_hash,))
            existing = cursor.fetchone()
            
            if existing:
                logger.info(f"Signature already exists: {signature_hash}")
                conn.close()
                return signature_hash
            
            # Insert new signature
            cursor.execute('''
                INSERT INTO threat_signatures 
                (signature_hash, pattern_data, detection_timestamp, confidence_score)
                VALUES (?, ?, ?, ?)
            ''', (signature_hash, signature_data, datetime.now(), confidence))
            
            conn.commit()
            conn.close()
            
            logger.info(f"New threat signature created: {signature_hash}")
            return signature_hash
            
        except Exception as e:
            logger.error(f"Error creating threat signature: {e}")
            return None
    
    def log_detection(self, client_id, signature_hash, confidence, metrics_data, tab_info):
        """Log detection for correlation analysis"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO detection_logs 
                (client_id, detection_timestamp, signature_hash, confidence_score, system_metrics, browser_tab_info)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (client_id, datetime.now(), signature_hash, confidence, 
                  json.dumps(metrics_data), json.dumps(tab_info)))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            logger.error(f"Error logging detection: {e}")
    
    def get_active_signatures(self):
        """Get all active threat signatures"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT signature_hash, pattern_data, detection_timestamp, confidence_score
                FROM threat_signatures 
                WHERE status = 'active'
                ORDER BY created_at DESC
            ''')
            
            signatures = cursor.fetchall()
            conn.close()
            
            return [
                {
                    'signature_hash': sig[0],
                    'pattern_data': json.loads(sig[1]),
                    'detection_timestamp': sig[2],
                    'confidence_score': sig[3]
                }
                for sig in signatures
            ]
        except Exception as e:
            logger.error(f"Error getting signatures: {e}")
            return []

# Initialize server
ml_server = CloudMLServer()

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({'status': 'healthy', 'timestamp': datetime.now().isoformat()})

@app.route('/detect', methods=['POST'])
def detect_anomaly():
    """Main anomaly detection endpoint"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        # Extract required fields
        client_id = data.get('client_id')
        metrics_data = data.get('metrics')
        tab_info = data.get('tab_info', {})
        
        if not client_id or not metrics_data:
            return jsonify({'error': 'Missing required fields'}), 400
        
        # Detect anomaly
        detection_result = ml_server.detect_anomaly(metrics_data)
        
        if 'error' in detection_result:
            return jsonify(detection_result), 500
        
        response = {
            'client_id': client_id,
            'detection_result': detection_result,
            'timestamp': datetime.now().isoformat()
        }
        
        # If anomaly detected, create signature and log
        if detection_result['is_anomaly']:
            signature_hash = ml_server.create_threat_signature(
                metrics_data, 
                detection_result['confidence']
            )
            
            if signature_hash:
                ml_server.log_detection(
                    client_id, 
                    signature_hash, 
                    detection_result['confidence'],
                    metrics_data,
                    tab_info
                )
                
                response['signature_hash'] = signature_hash
                response['action'] = 'block'
        
        return jsonify(response)
        
    except Exception as e:
        logger.error(f"Error in detect endpoint: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/signatures', methods=['GET'])
def get_signatures():
    """Get all active threat signatures"""
    try:
        signatures = ml_server.get_active_signatures()
        return jsonify({
            'signatures': signatures,
            'count': len(signatures),
            'timestamp': datetime.now().isoformat()
        })
    except Exception as e:
        logger.error(f"Error getting signatures: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/correlate', methods=['POST'])
def correlate_detection():
    """Correlate detection with browser traffic"""
    try:
        data = request.get_json()
        
        detection_timestamp = datetime.fromisoformat(data['detection_timestamp'])
        traffic_data = data['traffic_data']
        
        # Find traffic within time window (e.g., ±5 seconds)
        time_window = timedelta(seconds=5)
        
        correlated_tabs = []
        for tab in traffic_data:
            tab_timestamp = datetime.fromisoformat(tab['timestamp'])
            
            if abs(detection_timestamp - tab_timestamp) <= time_window:
                correlated_tabs.append({
                    'tab_id': tab['tab_id'],
                    'url': tab['url'],
                    'timestamp': tab['timestamp'],
                    'time_diff': abs((detection_timestamp - tab_timestamp).total_seconds())
                })
        
        return jsonify({
            'correlated_tabs': correlated_tabs,
            'detection_timestamp': detection_timestamp.isoformat(),
            'time_window': time_window.total_seconds()
        })
        
    except Exception as e:
        logger.error(f"Error in correlation: {e}")
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)

