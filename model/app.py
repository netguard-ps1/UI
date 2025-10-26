from flask import Flask, request, jsonify
import torch
import torch.nn as nn
import torch.nn.functional as F
from scapy.all import Ether
import binascii

# ========== MODEL SETUP ==========

class ETBERTClassifier(nn.Module):
    def __init__(self, vocab_size=65539, hidden_dim=256, num_heads=8,
                 num_layers=2, num_classes=20, max_len=512):
        super(ETBERTClassifier, self).__init__()

        self.token_embedding = nn.Embedding(vocab_size, hidden_dim)
        self.pos_embedding = nn.Embedding(max_len, hidden_dim)
        self.segment_embedding = nn.Embedding(2, hidden_dim)

        encoder_layer = nn.TransformerEncoderLayer(
            d_model=hidden_dim,
            nhead=num_heads,
            dim_feedforward=hidden_dim * 4,
            dropout=0.5,
            batch_first=True
        )
        self.transformer = nn.TransformerEncoder(encoder_layer, num_layers=num_layers)
        self.fc = nn.Linear(hidden_dim, num_classes)

    def forward(self, input_ids):
        bsz, seq_len = input_ids.size()
        tok_emb = self.token_embedding(input_ids)
        pos_ids = torch.arange(seq_len, device=input_ids.device).unsqueeze(0).expand(bsz, seq_len)
        pos_emb = self.pos_embedding(pos_ids)
        seg_ids = torch.zeros_like(input_ids)
        seg_emb = self.segment_embedding(seg_ids)
        x = tok_emb + pos_emb + seg_emb
        x = self.transformer(x)
        cls_repr = x[:, 0, :]
        logits = self.fc(cls_repr)
        return logits


# ========== LOAD MODEL ==========

device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
model = ETBERTClassifier()
model.load_state_dict(torch.load("etbert_model.pth", map_location=device))
model.to(device)
model.eval()

# Dummy tokenizer placeholder (replace with your actual one)
def packet_to_tokens(packet_input, max_len=512):
    if not isinstance(max_len, int):
        raise TypeError(f"max_len must be int, got {type(max_len)}")

    if isinstance(packet_input, tuple):
        packet_bytes = packet_input[0]   # unpack (bytes, label)
    else:
        packet_bytes = packet_input

    hex_str = packet_bytes.hex()
    tokens = [int(hex_str[i:i+4], 16) for i in range(0, len(hex_str), 4) if i + 4 <= len(hex_str)]

    CLS, SEP, PAD = 65536, 65537, 65538
    tokens = [CLS] + tokens[:max_len-2] + [SEP]
    tokens.extend([PAD] * (max_len - len(tokens)))

    return tokens

# ========== FLASK APP ==========

app = Flask(__name__)

@app.route("/predict_packet", methods=["POST"])
def predict_packet():
    try:
        data = request.json
        raw_hex = data["rawHex"]
        pkt_bytes = binascii.unhexlify(raw_hex)

        tokens = packet_to_tokens(pkt_bytes)
        input_tensor = torch.tensor([tokens], dtype=torch.long).to(device)

        with torch.no_grad():
            logits = model(input_tensor)
            probs = F.softmax(logits, dim=-1)
            pred_class = torch.argmax(probs, dim=-1).item()

        label = "Benign" if pred_class < 12 else "Malware"
        return jsonify({"prediction": label, "class_id": pred_class})

    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
