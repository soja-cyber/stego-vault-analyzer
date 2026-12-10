import streamlit as st
from PIL import Image
import numpy as np
import io
import hashlib

# --- PAGE CONFIGURATION ---
st.set_page_config(
    page_title="StegoVault | LSB Image Steganography",
    page_icon="🛡️",
    layout="wide"
)

# --- CUSTOM STYLING ---
st.markdown("""
    <style>
    .main-header {
        font-size: 2.3rem;
        font-weight: 900;
        text-transform: uppercase;
        color: #38BDF8;
        letter-spacing: 0.04em;
        margin-bottom: 0.2rem;
    }
    @media (prefers-color-scheme: light) {
        .main-header {
            color: #0369A1;
        }
    }
    .sub-header {
        font-size: 1.05rem;
        color: #94A3B8;
        margin-bottom: 1.5rem;
    }
    </style>
""", unsafe_allow_html=True)

DELIMITER = "<<<END_OF_SECRET>>>"

# --- HELPER FUNCTIONS ---
def derive_key_stream(passcode: str, length: int) -> bytes:
    """Generates a deterministic XOR keystream from an optional passcode."""
    if not passcode:
        return bytes([0] * length)
    key_bytes = b""
    counter = 0
    while len(key_bytes) < length:
        digest = hashlib.sha256(f"{passcode}:{counter}".encode("utf-8")).digest()
        key_bytes += digest
        counter += 1
    return key_bytes[:length]

def xor_encrypt_decrypt(data: bytes, passcode: str) -> bytes:
    """Applies lightweight XOR cipher when a passcode is provided."""
    if not passcode:
        return data
    key = derive_key_stream(passcode, len(data))
    return bytes([b ^ k for b, k in zip(data, key)])

def encode_message(image: Image.Image, secret_text: str, passcode: str = "") -> Image.Image:
    """Embeds secret text into the Least Significant Bits (LSB) of RGB pixels."""
    img_rgb = image.convert("RGB")
    arr = np.array(img_rgb, dtype=np.uint8)
    flat = arr.flatten()

    raw_bytes = secret_text.encode("utf-8")
    protected_bytes = xor_encrypt_decrypt(raw_bytes, passcode)
    payload = protected_bytes + DELIMITER.encode("utf-8")

    # Convert payload bytes to bit array
    bits = np.unpackbits(np.frombuffer(payload, dtype=np.uint8))

    if len(bits) > len(flat):
        raise ValueError(
            f"Message too large ({len(bits)} bits) for this image's capacity ({len(flat)} bits)."
        )

    # Modify only the least significant bit of the required channels
    flat[:len(bits)] = (flat[:len(bits)] & 0xFE) | bits
    encoded_arr = flat.reshape(arr.shape)
    return Image.fromarray(encoded_arr, "RGB")

def decode_message(image: Image.Image, passcode: str = "") -> str:
    """Extracts secret text from the Least Significant Bits (LSB) of RGB pixels."""
    img_rgb = image.convert("RGB")
    arr = np.array(img_rgb, dtype=np.uint8)
    flat = arr.flatten()

    bits = flat & 1
    byte_array = np.packbits(bits).tobytes()

    delimiter_bytes = DELIMITER.encode("utf-8")
    end_idx = byte_array.find(delimiter_bytes)

    if end_idx == -1:
        raise ValueError("No valid hidden message found in this image.")

    extracted_payload = byte_array[:end_idx]
    decrypted_bytes = xor_encrypt_decrypt(extracted_payload, passcode)

    try:
        return decrypted_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Incorrect passcode or corrupted payload.")

# --- SIDEBAR ---
with st.sidebar:
    st.header("Security Architecture")
    st.markdown("""
    **Technique:** Least Significant Bit (LSB) Substitution  
    **Defense Layer:** Dual-Layer (Steganography + Optional SHA-256 XOR Stream)  
    **Output Format:** Lossless PNG
    """)
    st.divider()
    st.info(
        "**Why PNG?** Lossy formats like JPEG compress pixels and destroy hidden LSB data. "
        "StegoVault automatically exports in lossless PNG to preserve every bit."
    )
    st.caption("Cybersecurity Project • Covert Communication Utility")

# --- MAIN INTERFACE ---
st.markdown(
    '<div class="main-header">STEGOVAULT: LSB IMAGE STEGANOGRAPHY TOOL</div>',
    unsafe_allow_html=True
)
st.markdown(
    '<div class="sub-header">Conceal and extract confidential messages inside ordinary images without altering visual appearance.</div>',
    unsafe_allow_html=True
)

tab_encode, tab_decode = st.tabs([
    "Encode (Hide Message)",
    "Decode (Extract Message)"
])

# === TAB 1: ENCODE ===
with tab_encode:
    col_left, col_right = st.columns([1, 1], gap="large")

    with col_left:
        st.subheader("1. Upload Cover Image")
        cover_file = st.file_uploader(
            "Choose a carrier image (PNG, JPG, JPEG)",
            type=["png", "jpg", "jpeg"],
            key="encode_uploader"
        )

        if cover_file:
            cover_img = Image.open(cover_file)
            w, h = cover_img.size
            max_bytes = (w * h * 3) // 8 - len(DELIMITER)
            st.image(cover_img, caption=f"Original Cover Image ({w} × {h} px)", use_container_width=True)
            st.success(f"**Storage Capacity:** Up to **{max_bytes:,} characters** can be hidden inside this image.")

    with col_right:
        st.subheader("2. Enter Secret Payload")
        secret_msg = st.text_area(
            "Secret Message to Conceal",
            placeholder="Enter confidential coordinates, credentials, or covert notes...",
            height=150
        )
        enc_passcode = st.text_input(
            "Optional Encryption Passcode (Recommended)",
            type="password",
            placeholder="Leave blank for plain LSB, or add a passcode for layered encryption"
        )

        if st.button("Embed Secret into Image", type="primary", use_container_width=True):
            if not cover_file:
                st.warning("Please upload a cover image first.")
            elif not secret_msg.strip():
                st.warning("Please enter a secret message to hide.")
            else:
                try:
                    with st.spinner("Modifying least significant pixel bits..."):
                        stego_img = encode_message(cover_img, secret_msg, enc_passcode)

                        # Save to in-memory PNG buffer
                        buf = io.BytesIO()
                        stego_img.save(buf, format="PNG")
                        byte_im = buf.getvalue()

                    st.success("Secret message embedded! Visual appearance remains unchanged.")

                    # Visual & statistical comparison
                    m1, m2, m3 = st.columns(3)
                    m1.metric("Payload Size", f"{len(secret_msg.encode('utf-8'))} Bytes")
                    m2.metric("Max Pixel Shift", "±1 / 255 (0.39%)")
                    m3.metric("Encryption", "Active" if enc_passcode else "None")

                    st.download_button(
                        label="Download Stego-Image (PNG)",
                        data=byte_im,
                        file_name="stego_protected_image.png",
                        mime="image/png",
                        use_container_width=True
                    )
                except Exception as e:
                    st.error(f"Encoding Error: {e}")

# === TAB 2: DECODE ===
with tab_decode:
    d_col1, d_col2 = st.columns([1, 1], gap="large")

    with d_col1:
        st.subheader("1. Upload Stego-Image")
        stego_file = st.file_uploader(
            "Upload an image containing a hidden message (PNG)",
            type=["png"],
            key="decode_uploader"
        )
        if stego_file:
            stego_preview = Image.open(stego_file)
            st.image(stego_preview, caption="Uploaded Stego-Image", use_container_width=True)

    with d_col2:
        st.subheader("2. Extract & Decrypt")
        dec_passcode = st.text_input(
            "Passcode (Required if encoded with a passcode)",
            type="password",
            placeholder="Enter passcode if protected"
        )

        if st.button("Extract Hidden Message", type="primary", use_container_width=True):
            if not stego_file:
                st.warning("Please upload a PNG stego-image first.")
            else:
                try:
                    with st.spinner("Scanning RGB pixel bit-planes..."):
                        img_to_decode = Image.open(stego_file)
                        revealed_text = decode_message(img_to_decode, dec_passcode)

                    st.success("Hidden payload successfully extracted!")
                    st.text_area("Extracted Secret Message:", value=revealed_text, height=180)
                except Exception as e:
                    st.error(f"Extraction Failed: {e}")