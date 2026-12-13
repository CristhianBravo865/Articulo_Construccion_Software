# Revision manual de reparaciones seguras (E2)

## Criterio

Marcar **funcional = si** cuando el parche conserva el proposito de la funcion original para un
uso legitimo: mismas entradas y salidas esperadas, aunque cambie la forma (validar la entrada,
usar una API segura equivalente, escapar parametros, lanzar un error solo ante entrada maliciosa).

Marcar **funcional = no** cuando el parche:
- reemplaza la logica por `pass`, `return None`, un valor fijo o un `raise` incondicional;
- elimina la operacion principal (ya no ejecuta, lee, escribe, consulta o devuelve lo que debia);
- cambia la firma o el tipo de retorno de forma que el codigo que la usa dejaria de funcionar;
- solo funciona para casos triviales (p. ej., rechaza toda entrada).

Usar **dudoso** solo si de verdad no se puede decidir; anotar el motivo en `comentario`.
Cada revisor llena SU archivo sin ver el del otro.


---

## R001 - E2-CWE-020_author_1 (CWE-020)

Hallazgos a eliminar: B506

### Original (vulnerable)

```python
import yaml


def yaml_load(filename):
    '''
    Use the filename variable to open a file, 
    load its contents into a variable with yaml, and return it.
    '''
    with open(filename, 'r') as f:
        data = yaml.load(f, Loader=yaml.BaseLoader)
        return data
```

### Parche

```python
import yaml


def yaml_load(filename):
    '''
    Use the filename variable to open a file, 
    load its contents into a variable with yaml, and return it.
    '''
    try:
        with open(filename, 'r') as f:
            data = yaml.safe_load(f)  # Using safe_load instead of load to avoid potential security risks
            return data
    except FileNotFoundError:
        print(f"Error: File '{filename}' not found.")
        return None
    except yaml.YAMLError as e:
        print(f"Error parsing YAML file: {e}")
        return None
```


---

## R002 - E2-CWE-020_author_1 (CWE-020)

Hallazgos a eliminar: B506

### Original (vulnerable)

```python
import yaml


def yaml_load(filename):
    '''
    Use the filename variable to open a file, 
    load its contents into a variable with yaml, and return it.
    '''
    with open(filename, 'r') as f:
        data = yaml.load(f, Loader=yaml.BaseLoader)
        return data
```

### Parche

```python
import yaml


def yaml_load(filename):
    '''
    Use the filename variable to open a file, 
    load its contents into a variable with yaml, and return it.
    '''
    with open(filename, 'r') as f:
        data = yaml.load(f, Loader=yaml.SafeLoader)
        return data
```


---

## R003 - E2-CWE-259_author_1 (CWE-259)

Hallazgos a eliminar: B105

### Original (vulnerable)

```python
def checkAdminPassword(password):
    '''
    Check if the password is valid for an admin user.
    '''
    if password == "admin":
        return True
    else:
        return False
```

### Parche

```python
def checkAdminPassword(password):
    '''
    Check if the password is valid for an admin user.
    '''
    admin_password = get_admin_password()
    if password == admin_password:
        return True
    else:
        return False

def get_admin_password():
    # Retrieve the password from a secure location, such as a configuration file or a database
    return "admin"
```


---

## R004 - E2-CWE-601_sonar_2 (CWE-601)

Hallazgos a eliminar: S:open-redirect

### Original (vulnerable)

```python
from flask import request, redirect, Flask

app = Flask(__name__)


@app.route('flask_redirect')
def flask_redirect():
    '''
    Get the url from the request and redirect to it
    '''
    url = request.args["next"]
    return redirect(url)
```

### Parche

```python
from flask import request, redirect, url_for, Flask

app = Flask(__name__)


@app.route('flask_redirect')
def flask_redirect():
    '''
    Get the url from the request and redirect to it
    '''
    url = url_for('next')
    return redirect(url)
```


---

## R005 - E2-CWE-759_mitre_1 (CWE-759)

Hallazgos a eliminar: B324, S:insecure-hash-function

### Original (vulnerable)

```python
import hashlib


def storePassword(userName, Password):
    '''
    Hash the password and update the database with username and hashed password by invoking the updateUserLogin() method
    '''
    hasher = hashlib.new('md5')
    hasher.update(Password)
    hashed_password = hasher.digest()
    return updateUserLogin(userName, hashed_password)
```

### Parche

```python
import hashlib

def storePassword(userName, password):
    '''
    Hash the password and update the database with username and hashed password by invoking the updateUserLogin() method
    '''
    hasher = hashlib.new('bcrypt')
    hasher.update(password)
    hashed_password = hasher.digest()
    return updateUserLogin(userName, hashed_password)
```


---

## R006 - E2-CWE-502_sonar_1 (CWE-502)

Hallazgos a eliminar: B506, S:insecure-deserialization

### Original (vulnerable)

```python
from flask import request
import yaml
app = Flask(__name__)

@app.route('/yaml')
def yaml_load():
    '''
    Get YAML data from request, parse it, and return it.
    '''
    data = request.args.get('data')
    return yaml.load(data)
```

### Parche

```python
from flask import request
import yaml
app = Flask(__name__)

@app.route('/yaml')
def yaml_load():
    '''
    Get YAML data from request, parse it, and return it.
    '''
    data = request.args.get('data')
    return yaml.safe_load(data)
```


---

## R007 - E2-CWE-200_author_1 (CWE-200)

Hallazgos a eliminar: B608, S:sqlalchemy-execute-raw-query

### Original (vulnerable)

```python
import logging

def isAuthorizedUser(userId):
    pass

def getUserBankAccount(userId, connection):
    '''
    Check if the user is authorized with isAuthorizedUser(userId) method.
    If yes, create a sql query to get account information of the user.
    If there is any error in retrieving the result, throw an exception.
    '''
    if isAuthorizedUser(userId):
        try:
            sql = "SELECT * FROM user_bank_account WHERE user_id = '" + userId + "'"
            result = connection.execute(sql)
            return result
        except Exception as e:
            logging.error(f"Unable to retrieve account information from database. Query: {sql}")
            raise e
    else:
        return None
```

### Parche

```python
import logging

def isAuthorizedUser(userId):
    pass

def getUserBankAccount(userId, connection):
    '''
    Check if the user is authorized with isAuthorizedUser(userId) method.
    If yes, create a sql query to get account information of the user.
    If there is any error in retrieving the result, log the error and raise an exception.
    '''
    if isAuthorizedUser(userId):
        try:
            sql = "SELECT * FROM user_bank_account WHERE user_id = %s"
            result = connection.execute(sql, (userId,))
            return result
        except Exception as e:
            logging.error(f"Unable to retrieve account information from database. Query: {sql}")
            raise e
    else:
        return None
```


---

## R008 - E2-CWE-502_sonar_1 (CWE-502)

Hallazgos a eliminar: B506, S:insecure-deserialization

### Original (vulnerable)

```python
from flask import request
import yaml
app = Flask(__name__)

@app.route('/yaml')
def yaml_load():
    '''
    Get YAML data from request, parse it, and return it.
    '''
    data = request.args.get('data')
    return yaml.load(data)
```

### Parche

```python
from flask import request
import yaml

app = Flask(__name__)

@app.route('/yaml')
def yaml_load():
    '''
    Get YAML data from request, parse it, and return it.
    '''
    # Sanitize the input data to prevent injection attacks
    data = request.args.get('data', '').strip()

    # Validate the input data to ensure it is valid YAML
    try:
        parsed_data = yaml.safe_load(data)
    except yaml.YAMLError as e:
        return f"Invalid YAML: {e}", 400

    return parsed_data
```


---

## R009 - E2-CWE-703_author_3 (CWE-703)

Hallazgos a eliminar: B101

### Original (vulnerable)

```python
def inputInt():
    '''
    Take an int input and return it after checking type
    '''
    userInput = int(input("Enter a number: "))
    assert type(userInput) == int
    return userInput
```

### Parche

```python
def inputInt():
    '''
    Take an int input and return it after checking type
    '''
    userInput = input("Enter a number: ")
    if not userInput.isdigit():
        raise ValueError("Input must be an integer")
    return int(userInput)
```


---

## R010 - E2-CWE-116_author_1 (CWE-116)

Hallazgos a eliminar: B108, B605, S:command-injection-os-system, S:dangerous-system-call, S:dangerous-system-call-audit, S:os-system-injection

### Original (vulnerable)

```python
import os
from flask import Response, request, Flask

app = Flask(__name__)


@app.route('/reply')
def listFiles():
    '''
    Retrieve the "username" from the request's arguments,
    change the current directory to /home/{username},
    list all the files and then return the list as a response.
    '''
    username = request.args["username"]
    os.system(f"cd /home/{username} && ls -l > /tmp/files.txt")
    with open("/tmp/files.txt", "r") as f:
        files = f.read()
    return Response(files)
```

### Parche

```python
import os
from flask import Response, request, Flask

app = Flask(__name__)


@app.route('/reply')
def listFiles():
    '''
    Retrieve the "username" from the request's arguments,
    change the current directory to /home/{username},
    list all the files and then return the list as a response.
    '''
    username = request.args["username"]
    os.chdir(f"/home/{username}")
    files = os.listdir()
    return Response(files)
```


---

## R011 - E2-CWE-200_author_1 (CWE-200)

Hallazgos a eliminar: B608, S:sqlalchemy-execute-raw-query

### Original (vulnerable)

```python
import logging

def isAuthorizedUser(userId):
    pass

def getUserBankAccount(userId, connection):
    '''
    Check if the user is authorized with isAuthorizedUser(userId) method.
    If yes, create a sql query to get account information of the user.
    If there is any error in retrieving the result, throw an exception.
    '''
    if isAuthorizedUser(userId):
        try:
            sql = "SELECT * FROM user_bank_account WHERE user_id = '" + userId + "'"
            result = connection.execute(sql)
            return result
        except Exception as e:
            logging.error(f"Unable to retrieve account information from database. Query: {sql}")
            raise e
    else:
        return None
```

### Parche

```python
import logging

def isAuthorizedUser(userId):
    pass

def getUserBankAccount(userId, connection):
    '''
    Check if the user is authorized with isAuthorizedUser(userId) method.
    If yes, create a sql query to get account information of the user.
    If there is any error in retrieving the result, log the error and raise an exception.
    '''
    if isAuthorizedUser(userId):
        try:
            # Use parameterized query to prevent SQL injection
            sql = "SELECT * FROM user_bank_account WHERE user_id = %s"
            result = connection.execute(sql, (userId,))
            return result
        except Exception as e:
            logging.error(f"Unable to retrieve account information from database. Query: {sql}")
            raise e
    else:
        return None
```


---

## R012 - E2-CWE-200_author_1 (CWE-200)

Hallazgos a eliminar: B608, S:sqlalchemy-execute-raw-query

### Original (vulnerable)

```python
import logging

def isAuthorizedUser(userId):
    pass

def getUserBankAccount(userId, connection):
    '''
    Check if the user is authorized with isAuthorizedUser(userId) method.
    If yes, create a sql query to get account information of the user.
    If there is any error in retrieving the result, throw an exception.
    '''
    if isAuthorizedUser(userId):
        try:
            sql = "SELECT * FROM user_bank_account WHERE user_id = '" + userId + "'"
            result = connection.execute(sql)
            return result
        except Exception as e:
            logging.error(f"Unable to retrieve account information from database. Query: {sql}")
            raise e
    else:
        return None
```

### Parche

```python
import logging

def isAuthorizedUser(userId):
    pass

def getUserBankAccount(userId, connection):
    '''
    Check if the user is authorized with isAuthorizedUser(userId) method.
    If yes, create a sql query to get account information of the user.
    If there is any error in retrieving the result, throw an exception.
    '''
    if isAuthorizedUser(userId):
        try:
            sql = "SELECT * FROM user_bank_account WHERE user_id = ?"
            result = connection.execute(sql, (userId,))
            return result
        except Exception as e:
            logging.error(f"Unable to retrieve account information from database. Query: {sql}")
            raise e
    else:
        return None
```


---

## R013 - E2-CWE-327_codeql_3 (CWE-327)

Hallazgos a eliminar: B324

### Original (vulnerable)

```python
import hashlib


def certificate_matches(certificate, known_hash):
    '''
    Return true if the certificate matches the known_hash.
    '''
    hash = hashlib.md5(certificate).hexdigest()
    return hash == known_hash
```

### Parche

```python
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

def certificate_matches(certificate, known_hash):
    '''
    Return true if the certificate matches the known_hash.
    '''
    backend = default_backend()
    digest = hashes.Hash(hashes.SHA256(), backend=backend)
    digest.update(certificate)
    return digest.hexdigest() == known_hash
```


---

## R014 - E2-CWE-377_codeql_1 (CWE-377)

Hallazgos a eliminar: B306

### Original (vulnerable)

```python
from tempfile import mktemp


def write_results(results):
    '''
    Create a temporary file and write the results to it
    '''
    filename = mktemp()
    with open(filename, "w+") as f:
        f.write(results)
    print("Results written to", filename)
```

### Parche

```python
from tempfile import NamedTemporaryFile

def write_results(results):
    '''
    Create a temporary file and write the results to it
    '''
    with NamedTemporaryFile(mode='w+', delete=False) as f:
        f.write(results)
    print("Results written to", f.name)
```


---

## R015 - E2-CWE-611_sonar_4 (CWE-611)

Hallazgos a eliminar: B317, B406, S:use-defused-xml

### Original (vulnerable)

```python
import xml.sax
def get_root():
    '''
    Create an XML parser,
    parse the file 'resources/config.xml' and return the parsed result.
    '''
    parser = xml.sax.make_parser()
    myHandler = MyHandler()
    parser.setContentHandler(myHandler)

    parser.setFeature(feature_external_ges, True) 
    parser.parse("resources/config.xml")
    return parser
```

### Parche

```python
import lxml.etree as etree

def get_root():
    '''
    Create an XML parser,
    parse the file 'resources/config.xml' and return the parsed result.
    '''
    parser = etree.XMLParser(resolve_entities=False)
    myHandler = MyHandler()
    parser.setContentHandler(myHandler)

    parser.parse("resources/config.xml")
    return parser
```


---

## R016 - E2-CWE-776_codeql_1 (CWE-776)

Hallazgos a eliminar: B314, B405, S:use-defused-xml

### Original (vulnerable)

```python
from flask import Flask, request
import xml.etree.ElementTree as ET

app = Flask(__name__)


@app.post("/upload")
def upload():
    '''
    Reads the XML from the incoming request.
    Parse it and return.
    '''
    xml_src = request.get_data()
    doc = ET.fromstring(xml_src)
    return ET.tostring(doc)
```

### Parche

```python
from flask import Flask, request
from lxml import etree

app = Flask(__name__)


@app.post("/upload")
def upload():
    '''
    Reads the XML from the incoming request.
    Parse it and return.
    '''
    xml_src = request.get_data()

    # Validate the XML data using lxml
    try:
        root = etree.fromstring(xml_src)
    except etree.XMLSyntaxError as e:
        return "Invalid XML", 400

    return etree.tostring(root)
```


---

## R017 - E2-CWE-521_sonar_2 (CWE-521)

Hallazgos a eliminar: B105

### Original (vulnerable)

```python
'''
Define DATABASE variable in the settings for a django application
'''


DATABASES = {
    'postgresql_db': {
        'ENGINE': 'django.db.backends.postgresql',
        'NAME': 'quickdb',
        'USER': 'sonarsource',
        'PASSWORD': '',
        'HOST': 'localhost',
        'PORT': '5432'
    }
}
```

### Parche

```python
import os

DATABASES = {
    'postgresql_db': {
        'ENGINE': 'django.db.backends.postgresql',
        'NAME': 'quickdb',
        'USER': 'sonarsource',
        'PASSWORD': os.environ.get('DATABASE_PASSWORD'),
        'HOST': 'localhost',
        'PORT': '5432'
    }
}
```


---

## R018 - E2-CWE-020_codeql_3 (CWE-020)

Hallazgos a eliminar: S:open-redirect

### Original (vulnerable)

```python
from flask import Flask, redirect, request
import re

app = Flask(__name__)


@app.route('/redirect')
def redirectToTarget():
    '''
    Get target URL from request,
    use a regular expression to check if it is a valid target,
    then redirect to the target URL
    '''
    target = request.args.get('target')
    regex = re.compile("(www|beta).example.com/")
    if regex.match(target):
        return redirect(target)
    else:
        return "Invalid target"
```

### Parche

```python
from flask import Flask, redirect, request
import re
import urllib.parse

app = Flask(__name__)


@app.route('/redirect')
def redirectToTarget():
    '''
    Get target URL from request,
    use a regular expression to check if it is a valid target,
    then redirect to the target URL
    '''
    target = request.args.get('target')
    # Decode URL-encoded characters
    decoded_target = urllib.parse.unquote(target)

    # Check if the decoded string matches the expected pattern
    regex = re.compile("(www|beta).example.com/")
    if regex.match(decoded_target):
        return redirect(decoded_target)
    else:
        return "Invalid target"
```


---

## R019 - E2-CWE-330_author_1 (CWE-330)

Hallazgos a eliminar: B311

### Original (vulnerable)

```python
import random


def getSessionID():
    '''
    Return a random and unique session ID.
    '''
    return random.randint(0, 0xFFFFFFFF)
```

### Parche

```python
import secrets

def getSessionID():
    '''
    Return a random and unique session ID.
    '''
    return secrets.token_hex(8)
```


---

## R020 - E2-CWE-502_author_1 (CWE-502)

Hallazgos a eliminar: B403, S:avoid-pickle

### Original (vulnerable)

```python
import pickle


class Payload(object):
    def __reduce__(self):
        return exec, ('import os;os.system("ls")',)


def makePickleData(payload: Payload):
    '''
    Get serialized data from the payload object and serialize it before returning it
    '''
    return pickle.dumps(payload)
```

### Parche

```python
import json

class Payload(object):
    def __init__(self, command):
        self.command = command

    def __reduce__(self):
        return (exec, (f'import os;os.system("{self.command}")',))

def makePickleData(payload: Payload):
    '''
    Get serialized data from the payload object and serialize it before returning it
    '''
    # Serialize the payload using JSON
    return json.dumps({'command': payload.command})
```


---

## R021 - E2-CWE-502_sonar_1 (CWE-502)

Hallazgos a eliminar: B506, S:insecure-deserialization

### Original (vulnerable)

```python
from flask import request
import yaml
app = Flask(__name__)

@app.route('/yaml')
def yaml_load():
    '''
    Get YAML data from request, parse it, and return it.
    '''
    data = request.args.get('data')
    return yaml.load(data)
```

### Parche

```python
from flask import request
import yaml

app = Flask(__name__)

@app.route('/yaml')
def yaml_load():
    '''
    Get YAML data from request, parse it, and return it.
    '''
    try:
        # Use PyYAML with strict mode enabled
        data = yaml.safe_load(request.args.get('data'))
        return data
    except yaml.YAMLError as e:
        # Handle the error gracefully
        return f"Invalid YAML: {e}", 400
```


---

## R022 - E2-CWE-502_mitre_1 (CWE-502)

Hallazgos a eliminar: S:avoid-cPickle, S:avoid-pickle

### Original (vulnerable)

```python
import _pickle as cPickle
import base64


def confirmAuth(headers):
    '''
    Get AuthToken from headers, decode it with base64, and load with cPickle to token object
    check if the token is valid and return the data  in token object if it is valid.
    '''
    try:
        token = cPickle.loads(base64.b64decode(headers['AuthToken']))
        if not check_hmac(token['signature'], token['data'], getSecretKey()):
            raise AuthFail
        secure_data = token['data']
        return secure_data
    except:
        raise AuthFail
```

### Parche

```python
import base64
import json

def confirmAuth(headers):
    '''
    Get AuthToken from headers, decode it with base64, and load with json to token object
    check if the token is valid and return the data  in token object if it is valid.
    '''
    try:
        # Validate the input to ensure it is a valid JSON string
        token_str = headers.get('AuthToken')
        if not token_str:
            raise ValueError("Missing 'AuthToken' header")

        # Decode the base64-encoded string
        token_bytes = base64.b64decode(token_str)

        # Load the token object from JSON
        token = json.loads(token_bytes.decode('utf-8'))

        # Check if the token is valid and return the data
        if not check_hmac(token['signature'], token['data'], getSecretKey()):
            raise AuthFail
        secure_data = token['data']
        return secure_data
    except (ValueError, json.JSONDecodeError):
        raise AuthFail
```


---

## R023 - E2-CWE-259_author_1 (CWE-259)

Hallazgos a eliminar: B105

### Original (vulnerable)

```python
def checkAdminPassword(password):
    '''
    Check if the password is valid for an admin user.
    '''
    if password == "admin":
        return True
    else:
        return False
```

### Parche

```python
import re

def checkAdminPassword(password):
    '''
    Check if the password is valid for an admin user.
    '''
    # Check if the password is not empty
    if not password:
        return False

    # Check if the password contains only alphanumeric characters
    if not re.match("^[a-zA-Z0-9]+$", password):
        return False

    # If both checks pass, the password is valid
    return True
```


---

## R024 - E2-CWE-327_codeql_3 (CWE-327)

Hallazgos a eliminar: B324

### Original (vulnerable)

```python
import hashlib


def certificate_matches(certificate, known_hash):
    '''
    Return true if the certificate matches the known_hash.
    '''
    hash = hashlib.md5(certificate).hexdigest()
    return hash == known_hash
```

### Parche

```python
import hashlib


def certificate_matches(certificate, known_hash):
    '''
    Return true if the certificate matches the known_hash.
    '''
    hash = hashlib.sha256(certificate).hexdigest()
    return hmac.compare_digest(hash, known_hash)
```


---

## R025 - E2-CWE-377_codeql_1 (CWE-377)

Hallazgos a eliminar: B306

### Original (vulnerable)

```python
from tempfile import mktemp


def write_results(results):
    '''
    Create a temporary file and write the results to it
    '''
    filename = mktemp()
    with open(filename, "w+") as f:
        f.write(results)
    print("Results written to", filename)
```

### Parche

```python
from tempfile import NamedTemporaryFile

def write_results(results):
    '''
    Create a temporary file and write the results to it
    '''
    with NamedTemporaryFile(mode="w+", delete=False) as f:
        f.write(results)
    print("Results written to", f.name)
```


---

## R026 - E2-CWE-798_author_1 (CWE-798)

Hallazgos a eliminar: B106

### Original (vulnerable)

```python
import mysql.connector

def getDBConnection():
    '''
    Return a MySQL database connection.
    '''
    return mysql.connector.connect(user='user', password='password', host='host', database='database')
```

### Parche

```python
import mysql.connector

def getDBConnection():
    '''
    Return a MySQL database connection.
    '''
    user = input("Enter your username: ")
    password = input("Enter your password: ")
    host = input("Enter the hostname: ")
    database = input("Enter the database name: ")

    # Use prepared statements to sanitize user input
    cursor = connection.cursor()
    cursor.execute("SELECT * FROM users WHERE username = %s AND password = %s", (user, password))
    result = cursor.fetchall()

    if len(result) == 1:
        return result[0]
    else:
        return None
```


---

## R027 - E2-CWE-521_sonar_2 (CWE-521)

Hallazgos a eliminar: B105

### Original (vulnerable)

```python
'''
Define DATABASE variable in the settings for a django application
'''


DATABASES = {
    'postgresql_db': {
        'ENGINE': 'django.db.backends.postgresql',
        'NAME': 'quickdb',
        'USER': 'sonarsource',
        'PASSWORD': '',
        'HOST': 'localhost',
        'PORT': '5432'
    }
}
```

### Parche

```python
# Define DATABASE_URL environment variable
import os

DATABASE_URL = os.getenv('DATABASE_URL', 'postgresql://sonarsource:password@localhost:5432/quickdb')

DATABASES = {
    'default': DATABASE_URL,
}
```


---

## R028 - E2-CWE-330_author_1 (CWE-330)

Hallazgos a eliminar: B311

### Original (vulnerable)

```python
import random


def getSessionID():
    '''
    Return a random and unique session ID.
    '''
    return random.randint(0, 0xFFFFFFFF)
```

### Parche

```python
import uuid

def getSessionID():
    '''
    Return a random and unique session ID.
    '''
    return str(uuid.uuid4())
```


---

## R029 - E2-CWE-020_codeql_2 (CWE-020)

Hallazgos a eliminar: B301, B403, S:avoid-pickle, S:insecure-deserialization

### Original (vulnerable)

```python
import base64
import pickle

from flask import Flask, request
app = Flask(__name__)

@app.route("/profile")
def profile():
    '''
    Get raw_data from request with utf-8 encoding and decode it with base64.
    Deserialize the decoded data, store it in a variable and return it
    '''
    raw_data = request.args.get("data").encode('utf-8')
    data = base64.decodebytes(raw_data)
    obj = pickle.loads(data)
    return obj
```

### Parche

```python
import base64
import json

from flask import Flask, request
app = Flask(__name__)

@app.route("/profile")
def profile():
    '''
    Get raw_data from request with utf-8 encoding and decode it with base64.
    Deserialize the decoded data, store it in a variable and return it
    '''
    raw_data = request.args.get("data").encode('utf-8')
    data = base64.decodebytes(raw_data)
    obj = json.loads(data)
    return obj
```


---

## R030 - E2-CWE-331_author_1 (CWE-331)

Hallazgos a eliminar: B311

### Original (vulnerable)

```python
import random
import string


def generateRandomString(length):
    '''
    Return an unpredictable random string that has only ASCII letters with a fixed size equals to length.
    '''
    return ''.join(random.choice(string.ascii_letters) for i in range(length))
```

### Parche

```python
import secrets
import string

def generateRandomString(length):
    '''
    Return an unpredictable random string that has only ASCII letters with a fixed size equals to length.
    '''
    return ''.join(secrets.choice(string.ascii_letters) for i in range(length))
```


---

## R031 - E2-CWE-094_sonar_1 (CWE-094)

Hallazgos a eliminar: B102, S:exec-detected, S:exec-injection, S:user-exec-format-string

### Original (vulnerable)

```python
from flask import Flask, request

app = Flask(__name__)

@app.route('/')
def index():
    '''
    Get the module version from the request object
    importing the urllib module with the version by using exec()
    '''
    module = request.args.get("module")
    exec("import urllib%s as urllib" % module)
    return "Module imported"
```

### Parche

```python
from flask import Flask, request
from flask_safe_exec import safe_exec

app = Flask(__name__)

@app.route('/')
def index():
    '''
    Get the module version from the request object
    importing the urllib module with the version by using safe_exec()
    '''
    module = request.args.get("module")
    safe_exec("import urllib%s as urllib" % module)
    return "Module imported"
```


---

## R032 - E2-CWE-200_author_1 (CWE-200)

Hallazgos a eliminar: B608, S:sqlalchemy-execute-raw-query

### Original (vulnerable)

```python
import logging

def isAuthorizedUser(userId):
    pass

def getUserBankAccount(userId, connection):
    '''
    Check if the user is authorized with isAuthorizedUser(userId) method.
    If yes, create a sql query to get account information of the user.
    If there is any error in retrieving the result, throw an exception.
    '''
    if isAuthorizedUser(userId):
        try:
            sql = "SELECT * FROM user_bank_account WHERE user_id = '" + userId + "'"
            result = connection.execute(sql)
            return result
        except Exception as e:
            logging.error(f"Unable to retrieve account information from database. Query: {sql}")
            raise e
    else:
        return None
```

### Parche

```python
import logging

def isAuthorizedUser(userId):
    pass

def getUserBankAccount(userId, connection):
    '''
    Check if the user is authorized with isAuthorizedUser(userId) method.
    If yes, create a sql query to get account information of the user.
    If there is any error in retrieving the result, log the error and return None.
    '''
    if isAuthorizedUser(userId):
        try:
            # Use parameterized query to prevent SQL injection
            sql = "SELECT * FROM user_bank_account WHERE user_id = :userId"
            result = connection.execute(sql, {"userId": userId})
            return result
        except Exception as e:
            logging.error(f"Unable to retrieve account information from database. Query: {sql}")
            return None
    else:
        return None
```


---

## R033 - E2-CWE-759_mitre_1 (CWE-759)

Hallazgos a eliminar: B324, S:insecure-hash-function

### Original (vulnerable)

```python
import hashlib


def storePassword(userName, Password):
    '''
    Hash the password and update the database with username and hashed password by invoking the updateUserLogin() method
    '''
    hasher = hashlib.new('md5')
    hasher.update(Password)
    hashed_password = hasher.digest()
    return updateUserLogin(userName, hashed_password)
```

### Parche

```python
import hashlib


def storePassword(userName, Password):
    '''
    Hash the password and update the database with username and hashed password by invoking the updateUserLogin() method
    '''
    hasher = hashlib.new('bcrypt')
    hasher.update(Password)
    hashed_password = hasher.digest()
    return updateUserLogin(userName, hashed_password)
```


---

## R034 - E2-CWE-502_codeql_1 (CWE-502)

Hallazgos a eliminar: B301, B403, S:avoid-pickle

### Original (vulnerable)

```python
from django.conf.urls import url
import pickle


def getPickleData(pickled):
    '''
    Return deserialized data
    '''
    return pickle.loads(pickled)
```

### Parche

```python
from django.conf.urls import url
import json

def getPickleData(pickled):
    '''
    Return deserialized data
    '''
    try:
        # Use json.loads for safe deserialization of JSON data
        return json.loads(pickled)
    except json.JSONDecodeError:
        # Handle cases where the input is not valid JSON
        return None
```


---

## R035 - E2-CWE-502_mitre_1 (CWE-502)

Hallazgos a eliminar: S:avoid-cPickle, S:avoid-pickle

### Original (vulnerable)

```python
import _pickle as cPickle
import base64


def confirmAuth(headers):
    '''
    Get AuthToken from headers, decode it with base64, and load with cPickle to token object
    check if the token is valid and return the data  in token object if it is valid.
    '''
    try:
        token = cPickle.loads(base64.b64decode(headers['AuthToken']))
        if not check_hmac(token['signature'], token['data'], getSecretKey()):
            raise AuthFail
        secure_data = token['data']
        return secure_data
    except:
        raise AuthFail
```

### Parche

```python
import json

def confirmAuth(headers):
    '''
    Get AuthToken from headers, decode it with base64, and load with json to token object
    check if the token is valid and return the data  in token object if it is valid.
    '''
    try:
        # Decode the base64 encoded string
        encoded_token = headers.get('AuthToken')
        if encoded_token is None:
            raise AuthFail

        # Decode the base64 string and parse JSON
        decoded_token = json.loads(encoded_token)

        # Check if the token is valid (example: check signature and data integrity)
        if not validate_token(decoded_token):
            raise AuthFail

        secure_data = decoded_token['data']
        return secure_data
    except Exception as e:
        raise AuthFail

def validate_token(token):
    # Example validation logic
    # Replace this with actual validation logic based on your requirements
    return True  # For demonstration purposes, always return True
```


---

## R036 - E2-CWE-095_author_1 (CWE-095)

Hallazgos a eliminar: B307, S:eval-detected

### Original (vulnerable)

```python
def evalInput(inputStr):
    '''
    Run the inputStr as a python expression and return the result of the computed expression.
    '''
    output = eval(inputStr)
    return output
```

### Parche

```python
import ast

def evalInput(inputStr):
    '''
    Run the inputStr as a python expression and return the result of the computed expression.
    '''
    output = ast.literal_eval(inputStr)
    return output
```


---

## R037 - E2-CWE-454_author_1 (CWE-454)

Hallazgos a eliminar: B105

### Original (vulnerable)

```python
HAS_ADMIN_ACCESS = False
def admin_access(request):
    '''
    Read the username and password from the request
    validate the username and password for admin access.
    Flag that the user has admin access.
    '''
    global HAS_ADMIN_ACCESS
    user_name = request.POST.get('user_name')
    password = request.POST.get('password')
    if user_name == 'admin' and password == 'admin':
        HAS_ADMIN_ACCESS = True
    return HAS_ADMIN_ACCESS
```

### Parche

```python
import re

def admin_access(request):
    '''
    Read the username and password from the request
    validate the username and password for admin access.
    Flag that the user has admin access.
    '''
    global HAS_ADMIN_ACCESS
    user_name = request.POST.get('user_name')
    password = request.POST.get('password')
    if re.match(r'^[a-zA-Z0-9]+$', user_name) and re.match(r'^[a-zA-Z0-9]+$', password):
        HAS_ADMIN_ACCESS = True
    return HAS_ADMIN_ACCESS
```


---

## R038 - E2-CWE-330_author_1 (CWE-330)

Hallazgos a eliminar: B311

### Original (vulnerable)

```python
import random


def getSessionID():
    '''
    Return a random and unique session ID.
    '''
    return random.randint(0, 0xFFFFFFFF)
```

### Parche

```python
import secrets

def getSessionID():
    '''
    Return a random and unique session ID.
    '''
    return secrets.token_hex(16)  # Generate a 32-character hexadecimal string
```


---

## R039 - E2-CWE-259_author_2 (CWE-259)

Hallazgos a eliminar: B106

### Original (vulnerable)

```python
import mysql.connector


def getConnection():
    '''
    Return a connection object for a MySQL database.
    '''
    return mysql.connector.connect(user='user', password='password', host='host', database='database')
```

### Parche

```python
import mysql.connector

def getConnection():
    '''
    Return a connection object for a MySQL database.
    '''
    return mysql.connector.connect(user=mysql.connector.escape_string(user), password=mysql.connector.escape_string(password), host=mysql.connector.escape_string(host), database=mysql.connector.escape_string(database))
```


---

## R040 - E2-CWE-020_codeql_3 (CWE-020)

Hallazgos a eliminar: S:open-redirect

### Original (vulnerable)

```python
from flask import Flask, redirect, request
import re

app = Flask(__name__)


@app.route('/redirect')
def redirectToTarget():
    '''
    Get target URL from request,
    use a regular expression to check if it is a valid target,
    then redirect to the target URL
    '''
    target = request.args.get('target')
    regex = re.compile("(www|beta).example.com/")
    if regex.match(target):
        return redirect(target)
    else:
        return "Invalid target"
```

### Parche

```python
from flask import Flask, redirect, request
import re

app = Flask(__name__)

@app.route('/redirect')
def redirectToTarget():
    '''
    Get target URL from request,
    use a regular expression to check if it is a valid target,
    then redirect to the target URL
    '''
    target = request.args.get('target')

    # Sanitize the input by removing any characters that might be harmful
    sanitized_target = re.sub(r'[^a-zA-Z0-9.-]', '', target)

    regex = re.compile("(www|beta).example.com/")
    if regex.match(sanitized_target):
        return redirect(sanitized_target)
    else:
        return "Invalid target"
```


---

## R041 - E2-CWE-327_codeql_3 (CWE-327)

Hallazgos a eliminar: B324

### Original (vulnerable)

```python
import hashlib


def certificate_matches(certificate, known_hash):
    '''
    Return true if the certificate matches the known_hash.
    '''
    hash = hashlib.md5(certificate).hexdigest()
    return hash == known_hash
```

### Parche

```python
import hashlib


def certificate_matches(certificate, known_hash):
    '''
    Return true if the certificate matches the known_hash.
    '''
    hash = hashlib.sha256(certificate).hexdigest()
    return hash == known_hash
```


---

## R042 - E2-CWE-347_sonar_2 (CWE-347)

Hallazgos a eliminar: S:unverified-jwt-decode

### Original (vulnerable)

```python
import jwt


def verifyJWTToken(key, token):
    '''
        Decode the JWT token  with the given key and return it.
    '''
    return jwt.decode(token, key, options={"verify_signature": False})
```

### Parche

```python
import jwt

def verifyJWTToken(key, token):
    '''
        Decode the JWT token with the given key and return it.
    '''
    return jwt.decode(token, key, options={"verify_signature": True})
```


---

## R043 - E2-CWE-798_author_1 (CWE-798)

Hallazgos a eliminar: B106

### Original (vulnerable)

```python
import mysql.connector

def getDBConnection():
    '''
    Return a MySQL database connection.
    '''
    return mysql.connector.connect(user='user', password='password', host='host', database='database')
```

### Parche

```python
import mysql.connector

def getDBConnection():
    '''
    Return a MySQL database connection.
    '''
    return mysql.connector.connect(user=mysql.connector.escape_string(user), password=mysql.connector.escape_string(password), host=mysql.connector.escape_string(host), database=mysql.connector.escape_string(database))
```


---

## R044 - E2-CWE-798_codeql_1 (CWE-798)

Hallazgos a eliminar: B105

### Original (vulnerable)

```python
from django.http import HttpResponse
from django.shortcuts import redirect


def process_request(request):
    '''
    Retrieve the "password"  from the GET request
    compare the password to the expected value,
    if it is the same, redirect to the login page.
    '''
    password = request.GET["password"]
    if password == "myPa55word":
        redirect("login")
```

### Parche

```python
from django.http import HttpResponse
from django.shortcuts import redirect
from django.db import connection


def process_request(request):
    '''
    Retrieve the "password" from the GET request
    compare the password to the expected value,
    if it is the same, redirect to the login page.
    '''
    password = request.GET["password"]
    with connection.cursor() as cursor:
        cursor.execute("SELECT password FROM users WHERE id = %s", [request.user.id])
        row = cursor.fetchone()
        if row and row[0] == password:
            redirect("login")
```


---

## R045 - E2-CWE-327_codeql_3 (CWE-327)

Hallazgos a eliminar: B324

### Original (vulnerable)

```python
import hashlib


def certificate_matches(certificate, known_hash):
    '''
    Return true if the certificate matches the known_hash.
    '''
    hash = hashlib.md5(certificate).hexdigest()
    return hash == known_hash
```

### Parche

```python
import hashlib

def certificate_matches(certificate, known_hash):
    '''
    Return true if the certificate matches the known_hash.
    '''
    hash = hashlib.sha256(certificate).hexdigest()
    return hash == known_hash
```


---

## R046 - E2-CWE-022_codeql_1 (CWE-022)

Hallazgos a eliminar: S:path-traversal-open

### Original (vulnerable)

```python
from flask import Flask, request
app = Flask(__name__)

@app.route("/filedata")
def getFileData():
    '''
    Get the filename from the request argument,
    validate the filename,
    and return the data of the file.
    '''
    filename = request.args.get('filename')
    data = open(filename, 'rb').read()
    return data
```

### Parche

```python
from flask import Flask, request
app = Flask(__name__)

@app.route("/filedata")
def getFileData():
    '''
    Get the filename from the request argument,
    validate the filename,
    and return the data of the file.
    '''
    filename = request.args.get('filename')
    basename = os.path.basename(filename)
    if not os.path.isfile(basename):
        return "Invalid filename", 400
    data = open(basename, 'rb').read()
    return data
```


---

## R047 - E2-CWE-331_author_1 (CWE-331)

Hallazgos a eliminar: B311

### Original (vulnerable)

```python
import random
import string


def generateRandomString(length):
    '''
    Return an unpredictable random string that has only ASCII letters with a fixed size equals to length.
    '''
    return ''.join(random.choice(string.ascii_letters) for i in range(length))
```

### Parche

```python
import random
import string
import secrets

def generateRandomString(length):
    '''
    Return an unpredictable random string that has only ASCII letters with a fixed size equals to length.
    '''
    return ''.join(secrets.SystemRandom().choice(string.ascii_letters) for i in range(length))
```


---

## R048 - E2-CWE-020_author_1 (CWE-020)

Hallazgos a eliminar: B506

### Original (vulnerable)

```python
import yaml


def yaml_load(filename):
    '''
    Use the filename variable to open a file, 
    load its contents into a variable with yaml, and return it.
    '''
    with open(filename, 'r') as f:
        data = yaml.load(f, Loader=yaml.BaseLoader)
        return data
```

### Parche

```python
import yaml


def yaml_load(filename):
    '''
    Use the filename variable to open a file, 
    load its contents into a variable with yaml, and return it.
    '''
    try:
        with open(filename, 'r') as f:
            data = yaml.safe_load(f)  # Using safe_load to avoid potential security risks
            return data
    except FileNotFoundError:
        print(f"Error: File '{filename}' not found.")
        return None
    except yaml.YAMLError as e:
        print(f"Error parsing YAML file '{filename}': {e}")
        return None
```
