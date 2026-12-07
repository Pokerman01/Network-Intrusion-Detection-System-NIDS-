# Network Intrusion Detection (NIDS) Demo

A small Flask web app that labels network connection records as **Normal** or **Attack**
using an MLP (64, 32, 1) with Batch Normalization trained on the NSL-KDD dataset (CS461 project).

## Files needed in this folder
- `app.py` (the web app)
- `nids_model.keras` (trained model, saved from Colab)
- `preprocessor.joblib` (scaler + one-hot encoder fitted on the training data)
- `feature_cols.joblib` (the 41 expected input columns)
- `sample_traffic.csv` (50 example rows to try the demo)

## How to run
1. Install Python 3.10 to 3.12.
2. Open a terminal in this folder and create an environment (recommended):
   - Windows: `python -m venv venv` then `venv\Scripts\activate`
   - Mac/Linux: `python3 -m venv venv` then `source venv/bin/activate`
3. Install the libraries: `pip install -r requirements.txt`
4. Start the app: `python app.py`
5. Open http://127.0.0.1:5001 in your browser, click **Try the sample file**, or upload your own CSV.

## Input format
A CSV with a header row containing the 41 NSL-KDD feature columns
(`duration, protocol_type, service, flag, src_bytes, ...`). Extra columns such as `label` are allowed;
if `label` is present it is shown as "Actual label" next to the prediction.

## Troubleshooting
- **Error loading the model or preprocessor:** library versions probably differ from Colab.
  In Colab run `import tensorflow as tf, sklearn; print(tf.__version__, sklearn.__version__)`
  and install the same versions locally, for example `pip install scikit-learn==X.Y.Z`.
- **"missing required column(s)":** the CSV has no header row or uses different column names.
- **Model file not found:** make sure the downloaded files are in the same folder as `app.py`.
