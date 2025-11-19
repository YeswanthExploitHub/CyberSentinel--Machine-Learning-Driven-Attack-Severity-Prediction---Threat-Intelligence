# CyberSentinel: Machine Learning-Driven Attack Severity Prediction & Threat Intelligence

CyberSentinel is an end-to-end cybersecurity project that applies machine learning techniques to classify and predict attack severity using the UNSW-NB15 dataset.  
It includes model development, threat analysis, and an interactive Streamlit application for real-time severity prediction and insights.

---

## 🚀 Features

-  **Attack Severity Prediction** using optimized Random Forest, XGBoost, and Decision Tree models  
-  **Threat Intelligence Dashboard** built with Streamlit  
-  **Feature Correlation & Protocol Analysis**  
-  **SMOTE-based Class Balancing** for improved model performance  
-  **Hyperparameter Tuning with Optuna**  
-  **Upload CSV datasets** and get predictions instantly  
-  Designed for **cybersecurity analytics & research**


---

## 🔧 Technologies Used

- **Python**
- **Pandas, NumPy**
- **Scikit-Learn**
- **XGBoost**
- **Optuna**
- **SMOTE (Imbalanced-Learn)**
- **Streamlit**
- **Matplotlib / Seaborn**

---

## 🧪 Machine Learning Pipeline

1. **Data Preprocessing**  
   - Cleaning  
   - Label encoding  
   - Feature scaling  
2. **Class Balancing**  
   - Used SMOTE to balance High / Medium / Low classes  
3. **Model Training**  
   - Random Forest (optimized)  
   - XGBoost  
   - Decision Tree  
4. **Evaluation Metrics**  
   - Accuracy  
   - Precision  
   - Recall  
   - F1-score  
5. **Model Export**  
   - Models saved using Pickle for Streamlit integration  

---

## 🖥️ Streamlit Web App (Usage)

Run the app:

```bash
streamlit run app.py
