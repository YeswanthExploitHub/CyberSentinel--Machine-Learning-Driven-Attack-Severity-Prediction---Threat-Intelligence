import streamlit as st
import pandas as pd
import joblib
import plotly.express as px
import time
import numpy as np
from datetime import datetime, timedelta

# Title
st.title("Attack Severity Prediction & Log Analysis")

# File uploader for dataset
uploaded_file = st.file_uploader("Upload your dataset (CSV)", type="csv")

# Load the best-performing model and scaler
best_model = joblib.load("best_severity_prediction_model.joblib")
scaler = joblib.load("scaler.joblib")

# Define the feature set used during training
important_features = ['spkts', 'dpkts', 'sbytes', 'dbytes', 'rate', 'tcprtt', 'synack', 'ackdat',
                      'sinpkt', 'dinpkt', 'sload', 'dload', 'sttl', 'dttl', 'ct_srv_src', 'ct_state_ttl',
                      'ct_dst_ltm', 'ct_src_dport_ltm', 'ct_dst_sport_ltm', 'ct_dst_src_ltm',
                      'is_ftp_login', 'ct_ftp_cmd', 'ct_flw_http_mthd', 'ct_src_ltm', 'ct_srv_dst',
                      'is_sm_ips_ports']

if uploaded_file is not None:
    df = pd.read_csv(uploaded_file)
    st.write("### Uploaded Dataset", df.head())

    # Ensure dataset has source and destination IPs
    if 'src_ip' not in df.columns or 'dst_ip' not in df.columns:
        st.error("Dataset must contain 'src_ip' and 'dst_ip' columns.")
    else:
        # Add Date and Timestamp if missing
        if 'Date' not in df.columns:
            df['Date'] = pd.to_datetime(
                np.random.choice(pd.date_range("2023-01-01", "2024-03-01"), len(df))
            ).date
        
        if 'Timestamp' not in df.columns:
            df['Timestamp'] = [
                datetime.strftime(datetime.now() - timedelta(minutes=np.random.randint(0, 1440)), "%H:%M:%S")
                for _ in range(len(df))
            ]

        # Select only relevant features
        X = df[important_features] if all(feature in df.columns for feature in important_features) else df.select_dtypes(include=['int64', 'float64'])
        X = X.reindex(columns=important_features, fill_value=0)

        # Normalize data using the saved scaler
        X = pd.DataFrame(scaler.transform(X), columns=X.columns)

        # Predict using the best model
        predictions = best_model.predict(X)
        prediction_probs = best_model.predict_proba(X)
        severity_mapping = {0: 'Low', 1: 'Medium', 2: 'High'}
        df['Predicted Severity'] = [severity_mapping.get(pred, 'Unknown') for pred in predictions]
        df['Low Confidence'] = prediction_probs[:, 0]
        df['Medium Confidence'] = prediction_probs[:, 1]
        df['High Confidence'] = prediction_probs[:, 2]

        # **Predicted Attack Severity Distribution**
        st.write("### Predicted Attack Severity Distribution")
        severity_counts = df['Predicted Severity'].value_counts().reset_index()
        severity_counts.columns = ["Severity", "Count"]

        fig1 = px.pie(
            severity_counts, names="Severity", values="Count",
            title="Predicted Attack Severity Distribution",
            color="Severity",
            color_discrete_map={"Low": "green", "Medium": "orange", "High": "red"}
        )
        st.plotly_chart(fig1, use_container_width=True)

        # **IP Address Analysis**
        st.write("### IP Address Analysis")
        high_severity_ips = df[df['Predicted Severity'] == 'High'][['src_ip', 'Date', 'Timestamp']]
        st.write("#### Top Attacking IPs (High Severity)")
        st.dataframe(high_severity_ips.head(10))

        targeted_ips = df[df['Predicted Severity'] == 'High'][['dst_ip', 'Date', 'Timestamp']]
        st.write("#### Most Targeted IPs (High Severity)")
        st.dataframe(targeted_ips.head(10))

        # **Attack & Target Summary Table (with source → destination mapping)**
        st.write("### Attack & Target Summary")

        attack_counts = df['src_ip'].value_counts().reset_index()
        attack_counts.columns = ['IP Address', 'Attack Count']

        target_counts = df['dst_ip'].value_counts().reset_index()
        target_counts.columns = ['IP Address', 'Target Count']

        # Mapping Attacker -> Victim with Date and Timestamp, including Attack Count and Target Count
        attack_map = df.groupby(['src_ip', 'dst_ip', 'Date', 'Timestamp']).size().reset_index(name="Attack Frequency")

        # Merge attack counts and target counts with Date and Timestamp
        attack_counts = df['src_ip'].value_counts().reset_index()
        attack_counts.columns = ['Attacker IP', 'Attack Count']

        target_counts = df['dst_ip'].value_counts().reset_index()
        target_counts.columns = ['Victim IP', 'Target Count']

        # Merge attack_map with attack_counts and target_counts
        attack_map = pd.merge(attack_map, attack_counts, left_on='src_ip', right_on='Attacker IP', how='left')
        attack_map = pd.merge(attack_map, target_counts, left_on='dst_ip', right_on='Victim IP', how='left')

        # Remove the Attack Frequency column (optional, if not needed)
        attack_map = attack_map.drop(columns=["Attack Frequency"])

        # Display the updated Attacker → Victim Mapping table
        st.write("#### Attacker-Victim Insights")
        st.dataframe(attack_map.head(15))


        # **Feature Importance Visualization**
        if hasattr(best_model, "feature_importances_"):
            st.write("### Top 10 Feature Importances")
            importances = best_model.feature_importances_
            feature_names = X.columns
            feature_df = pd.DataFrame({'Feature': feature_names, 'Importance': importances}).sort_values(by='Importance', ascending=False).head(10)

            fig3 = px.bar(
                feature_df, x="Importance", y="Feature",
                title="Top 10 Most Important Features",
                orientation='h', color="Importance",
                color_continuous_scale="viridis"
            )
            st.plotly_chart(fig3, use_container_width=True)

        # **Real-Time Attack Category Analysis in Chunks**
        if "attack_cat" in df.columns:
            st.write("### Live Attack Category Analysis")
            attack_chart_placeholder = st.empty()
            attack_categories = df["attack_cat"].unique()
            color_map = {cat: px.colors.qualitative.Safe[i % len(px.colors.qualitative.Safe)] for i, cat in enumerate(attack_categories)}

            for i in range(0, len(df), 100):
                chunk = df.iloc[i:i+100]
                attack_counts = chunk["attack_cat"].value_counts().reset_index()
                attack_counts.columns = ["attack_cat", "count"]

                bar_fig = px.bar(
                    attack_counts, x="attack_cat", y="count",
                    title=f"Attack Category Distribution (Rows {i+1}-{i+100})",
                    color="attack_cat", text_auto=True,
                    color_discrete_map=color_map
                )
                attack_chart_placeholder.plotly_chart(bar_fig, use_container_width=True)
                time.sleep(3)
        else:
            st.error("The uploaded dataset does not contain the 'attack_cat' column.")
