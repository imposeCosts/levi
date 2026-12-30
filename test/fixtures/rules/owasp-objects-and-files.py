# Examples for rules/owasp-objects-and-files.yaml. Unsafe on purpose; nothing runs this file.
import os
import shutil
import uuid
import xml.sax
from pathlib import Path

import dill
import jsonpickle
import numpy as np
import yaml
from fastapi import UploadFile
from flask import request
from lxml import etree
from werkzeug.utils import secure_filename

# ruleid: levi.python.unsafe-loader
dill.loads(data)
# ruleid: levi.python.unsafe-loader
jsonpickle.decode(text)
# ruleid: levi.python.unsafe-loader
np.load("x.npy", allow_pickle=True)
# ruleid: levi.python.unsafe-loader
yaml.unsafe_load(text)
# ok: levi.python.unsafe-loader
yaml.safe_load(text)
# ok: levi.python.unsafe-loader
np.load("x.npy")

# ruleid: levi.python.xxe
etree.XMLParser(resolve_entities=True)
# ruleid: levi.python.xxe
etree.XMLParser(huge_tree=True, no_network=False)
reader = xml.sax.make_parser()
# ruleid: levi.python.xxe
reader.setFeature(xml.sax.handler.feature_external_ges, True)
# ok: levi.python.xxe
etree.XMLParser(resolve_entities=False, no_network=True)
# ok: levi.python.xxe
reader.setFeature(xml.sax.handler.feature_external_ges, False)


@app.route("/users", methods=["POST"])
def users():
    data = request.get_json()
    # ruleid: levi.python.mass-assignment
    User.objects.create(**data)
    # ruleid: levi.python.mass-assignment
    user = User(**request.json)
    db.session.add(user)
    for key, value in data.items():
        # ruleid: levi.python.mass-assignment
        setattr(user, key, value)
    for key, value in data.items():
        if key in FIELDS:
            # ok: levi.python.mass-assignment
            setattr(user, key, value)
    # ok: levi.python.mass-assignment
    User.objects.create(name=data["name"])
    fields = {"owner": current_user}
    fields["team"] = Team.get_by_id(data["team_id"])
    # ok: levi.python.mass-assignment
    member = Member(**fields)
    db.session.add(member)
    # Checked against a schema.
    # ok: levi.python.mass-assignment
    form = UserIn(**data)
    # ok: levi.python.mass-assignment
    User.objects.create(**{k: data[k] for k in FIELDS})
    # ok: levi.python.mass-assignment
    User.objects.create(**UserSchema().load(data))


@app.route("/upload", methods=["POST"])
def upload():
    file = request.files["file"]
    # ruleid: levi.python.upload-file-name
    file.save(os.path.join(UPLOADS, file.filename))
    # ok: levi.python.upload-file-name
    file.save(os.path.join(UPLOADS, secure_filename(file.filename)))


@api.post("/upload")
async def upload_file(file: UploadFile):
    # ruleid: levi.python.upload-file-name
    with open(f"uploads/{file.filename}", "wb") as out:
        shutil.copyfileobj(file.file, out)
    # ruleid: levi.python.upload-file-name
    target = UPLOADS / file.filename
    # ok: levi.python.upload-file-name
    target = UPLOADS / (uuid.uuid4().hex + Path(file.filename).suffix)
    # ok: levi.python.upload-file-name
    logger.info("stored %s", file.filename)
