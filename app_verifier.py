import os
import streamlit as st
import pandas as pd
import hashlib
import base64
import re
import tempfile

from openpyxl import load_workbook
from odf.opendocument import load as load_ods
from odf.table import Table, TableRow, TableCell
from odf.text import P
from odf import teletype

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature


# =========================================================
# NORMALIZE TEXT
# =========================================================

def normalize(text):

    text = str(text)

    text = text.lower()

    text = re.sub(r"\s+", " ", text)

    return text.strip()


# =========================================================
# CHECK APPROVAL FORMAT
# =========================================================

def check_approval(text):

    if text is None:
        return False

    text = normalize(text)

    pattern = r".+:\s*(ok|approved)$"

    return re.match(pattern, text)


# =========================================================
# ODS SUPPORT HELPERS
# =========================================================


def is_ods_file(file_path):
    return os.path.splitext(str(file_path))[1].lower() == ".ods"


def get_ods_cell_text(cell):

    text = teletype.extractText(cell)

    if text is not None:
        text = text.strip()

    if text:
        return text

    value = cell.getAttribute("value")

    if value is not None:
        return str(value)

    return ""


def load_ods_data(file_path):

    doc = load_ods(file_path)

    data = {}

    for table in doc.spreadsheet.getElementsByType(Table):

        sheet_name = table.getAttribute("name")

        rows = []

        for row in table.getElementsByType(TableRow):

            values = []

            for cell in row.getElementsByType(TableCell):

                repeat = cell.getAttribute("numbercolumnsrepeated")
                repeat = int(repeat) if repeat else 1

                cell_value = get_ods_cell_text(cell)

                for _ in range(repeat):
                    values.append(cell_value)

            while values and values[-1] == "":
                values.pop()

            row_repeat = row.getAttribute("numberrowsrepeated")
            row_repeat = int(row_repeat) if row_repeat else 1

            for _ in range(row_repeat):
                rows.append(values.copy())

        data[sheet_name] = rows

    return data


def load_spreadsheet_data(file_path):
    if is_ods_file(file_path):
        return load_ods_data(file_path)

    wb = load_workbook(file_path, data_only=False)
    data = {}

    for sheet_name in wb.sheetnames:
        ws = wb[sheet_name]
        rows = []

        for row in ws.iter_rows():
            rows.append([cell.value for cell in row])

        data[sheet_name] = rows

    return data


# =========================================================
# FIND SHEET CONTAINING SIGNATURE
# =========================================================

def find_signature(file_path):
    data = load_spreadsheet_data(file_path)

    if "Digital Signature" not in data:
        return None

    rows = data["Digital Signature"]

    if len(rows) < 2 or len(rows[1]) == 0:
        return None

    signature = rows[1][0]

    if signature is None or str(signature).strip() == "":
        return None

    return signature


# =========================================================
# GENERATE HASH AGAIN
# =========================================================

def generate_hash_from_excel(file_path):
    data = load_spreadsheet_data(file_path)

    collected = []

    # Sort sheet names
    for sheet_name in sorted(data.keys()):

        if sheet_name == "Digital Signature":
            continue

        rows = data[sheet_name]

        collected.append(f"---SHEET:{sheet_name}---")

        for row in rows:
            if row is None:
                continue
            for value in row:
                if value is None:
                    value = ""

                value = str(value).strip()
                value = value.replace("\r", "")
                value = value.replace("\n", " ")

                try:
                    numeric = float(value)
                    if numeric.is_integer():
                        value = str(int(numeric))
                except:
                    pass

                collected.append(value)

    content = "|".join(collected)
    hash_value = hashlib.sha256(content.encode("utf-8")).hexdigest()

    return hash_value


# =========================================================
# VERIFY SIGNATURE
# =========================================================

def verify_signature(hash_value, signature_b64, public_key_text):

    signature = base64.b64decode(signature_b64)

    public_key = serialization.load_pem_public_key(
        public_key_text.encode()
    )

    try:

        public_key.verify(

            signature,

            hash_value.encode(),

            padding.PKCS1v15(),

            hashes.SHA256()
        )

        return True

    except InvalidSignature:

        return False


# =========================================================
# STREAMLIT UI
# =========================================================

st.title("Digital Signature Verification")

uploaded_file = st.file_uploader(
    "Upload Signed Spreadsheet File",
    type=["xlsx", "ods"]
)

uploaded_public_key = st.file_uploader(
    "Upload Public Key (.pem)",
    type=["pem"]
)

verify_button = st.button("Verify Signature")


# =========================================================
# VERIFY
# =========================================================

if verify_button:

    if uploaded_file is None:

        st.error("Please upload signed Excel file")

    elif uploaded_public_key is None:

        st.error("Please upload public key")

    else:

        file_ext = os.path.splitext(uploaded_file.name)[1].lower()
        if file_ext not in [".xlsx", ".ods"]:
            file_ext = ".xlsx"

        with tempfile.NamedTemporaryFile(
            delete=False,
            suffix=file_ext
        ) as tmp:

            tmp.write(uploaded_file.read())

            temp_path = tmp.name

        try:

            # =============================================
            # FIND SIGNED SHEET
            # =============================================

            signature_b64 = find_signature(
                temp_path
            )

            if signature_b64 is None:

                st.error(
                    "Digital signature not found"
                )

            else:

                

                # =========================================
                # GENERATE HASH AGAIN
                # =========================================

                hash_value = generate_hash_from_excel(
                    temp_path
                )

                

                # =========================================
                # VERIFY SIGNATURE
                # =========================================

                public_key_text = uploaded_public_key.read().decode()
                valid = verify_signature(
                    hash_value,
                    signature_b64,
                    public_key_text
                )

                if valid:

                    st.success(
                        "SIGNATURE VALID\n\n"
                        "File is authentic and unchanged"
                    )

                else:

                    st.error(
                        "SIGNATURE INVALID\n\n"
                        "File contents were modified "
                        "or wrong public key used"
                    )

        except Exception as e:

            st.error(str(e))