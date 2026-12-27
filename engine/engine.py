#!/usr/bin/env python3
"""Camlite alert engine. Watches the cameras chosen in the app during the chosen hours,
looks for people (and vehicles) on the server, and writes alerts with a photo.
No NVR or camera detection signal is used."""
import datetime, hashlib, http.cookiejar, json, os, sqlite3, threading, time, urllib.parse, urllib.request
import cv2, numpy as np

HOME = os.environ.get('CAMLITE_DIR', '/opt/camlite')
MODEL = os.environ.get('CAMLITE_MODEL', HOME + '/ai/yolox_tiny.onnx')
IST = datetime.timezone(datetime.timedelta(hours=5, minutes=30))
PEOPLE, VEHICLES = {0: 'person'}, {2: 'vehicle', 3: 'vehicle', 5: 'vehicle', 7: 'vehicle'}
WAIT = 60          # seconds without the object before it counts as a new visit
STATUS = {}        # "site:camera" -> text

class Detector:
    SIZE = 416
    def __init__(self, path):
        self.net = cv2.dnn.readNet(path)
        self.lock = threading.Lock()
        grids, strides = [], []
        for s in (8, 16, 32):
            n = self.SIZE // s
            x, y = np.meshgrid(np.arange(n), np.arange(n))
            grids.append(np.stack((x, y), 2).reshape(-1, 2))
            strides.append(np.full((n * n, 1), s))
        self.grid, self.stride = np.concatenate(grids), np.concatenate(strides)

    def find(self, img, minimum=0.5):
        r = min(self.SIZE / img.shape[0], self.SIZE / img.shape[1])
        small = cv2.resize(img, (int(img.shape[1] * r), int(img.shape[0] * r)))
        pad = np.full((self.SIZE, self.SIZE, 3), 114, np.uint8)
        pad[:small.shape[0], :small.shape[1]] = small
        with self.lock:
            self.net.setInput(cv2.dnn.blobFromImage(pad))
            out = self.net.forward()[0].copy()
        xy = (out[:, :2] + self.grid) * self.stride
        wh = np.exp(out[:, 2:4]) * self.stride
        scores = out[:, 4:5] * out[:, 5:]
        cls = scores.argmax(1)
        conf = scores[np.arange(len(cls)), cls]
        keep = (conf >= minimum) & np.isin(cls, list(PEOPLE) + list(VEHICLES))
        boxes = np.concatenate((xy - wh / 2, wh), 1)[keep] / r
        conf, cls = conf[keep], cls[keep]
        pick = cv2.dnn.NMSBoxes(boxes.tolist(), conf.tolist(), minimum, 0.45) if len(conf) else []
        return [({**PEOPLE, **VEHICLES}[int(cls[i])], float(conf[i]), [int(v) for v in boxes[i]]) for i in np.array(pick).flatten()]

def overlap(a, b):
    w = max(0, min(a[0] + a[2], b[0] + b[2]) - max(a[0], b[0]))
    h = max(0, min(a[1] + a[3], b[1] + b[3]) - max(a[1], b[1]))
    both = w * h
    return both / float(a[2] * a[3] + b[2] * b[3] - both or 1)

class Platform:
    """The video platform on this server."""
    def __init__(self):
        env = dict(l.strip().split('=', 1) for l in open(HOME + '/.env') if '=' in l and not l.startswith('#'))
        self.env = {k: v.strip().strip('"\'') for k, v in env.items()}
        self.base = self.env.get('WVP_BASE', 'http://127.0.0.1:18080')
        self.domain = self.env.get('GB_DOMAIN', '4401020049')
        self.web = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def login(self):
        pw = hashlib.md5(self.env.get('WVP_PASS', '').encode()).hexdigest()
        j = json.load(self.web.open('%s/api/user/login?username=%s&password=%s' % (self.base, self.env.get('WVP_USER', 'admin'), pw), timeout=15))
        if str(j.get('code')) != '0':
            raise RuntimeError('video platform sign-in failed')

    def get(self, path):
        try:
            j = json.load(self.web.open(self.base + path, timeout=30))
        except Exception:
            j = None
        if not j or str(j.get('code')) == '401':
            self.login()
            j = json.load(self.web.open(self.base + path, timeout=30))
        return j

    def channel(self, cam):
        return self.domain + '132' + str(cam).zfill(7)

    def start(self, nvr, cam):
        for _ in range(7):
            j = self.get('/api/play/start/%s/%s' % (nvr, self.channel(cam)))
            if str(j.get('code')) != '0':
                raise RuntimeError('camera did not start')
            d = j.get('data') or {}
            if any(t.get('codec_type') == 0 and t.get('ready') for t in d.get('tracks') or []):
                break
            time.sleep(1.2)
        src = d.get('flv') or d.get('ws_flv') or '/%s/%s.flv' % (d.get('app'), d.get('streamId'))
        p = urllib.parse.urlparse(src)
        return 'http://127.0.0.1' + p.path + ('?' + p.query if p.query else '')

    def stop(self, nvr, cam):
        try:
            self.get('/api/play/stop/%s/%s' % (nvr, self.channel(cam)))
        except Exception:
            pass

def database():
    db = sqlite3.connect(HOME + '/camlite.db', timeout=20)
    db.row_factory = sqlite3.Row
    return db

def in_hours(start, end, now=None):
    t = (now or datetime.datetime.now(IST)).strftime('%H:%M')
    if start == end:
        return True
    return start <= t < end if start < end else t >= start or t < end

def wanted():
    """{(site, camera): settings} for every camera that should be watched right now."""
    out = {}
    db = database()
    try:
        for w in db.execute('SELECT w.*, s.nvr_id FROM watch w JOIN sites s ON s.id=w.site_id WHERE w.enabled=1'):
            if not in_hours(w['from_h'], w['to_h']):
                continue
            have = {r[0] for r in db.execute('SELECT idx FROM cams WHERE site_id=?', (w['site_id'],))}
            for cam in json.loads(w['cams'] or '[]'):
                if cam in have:
                    out[(w['site_id'], cam)] = {'nvr': w['nvr_id'], 'person': bool(w['person']), 'vehicle': bool(w['vehicle'])}
    finally:
        db.close()
    return out

def save_alert(site, cam, kind, frame, found):
    pic = frame.copy()
    for name, _, (x, y, w, h) in found:
        if name == kind:
            cv2.rectangle(pic, (x, y), (x + w, y + h), (0, 180, 255), max(2, pic.shape[1] // 320))
    if pic.shape[1] > 960:
        pic = cv2.resize(pic, (960, int(pic.shape[0] * 960 / pic.shape[1])))
    db = database()
    try:
        with db:
            row = db.execute('INSERT INTO alerts(site_id,type,cam,text,ts) VALUES(?,?,?,?,?)',
                             (site, kind, str(cam), '', int(time.time() * 1000)))
            # the photo is written before the alert becomes visible to the app
            cv2.imwrite('%s/shots/%d.jpg' % (HOME, row.lastrowid), pic, [cv2.IMWRITE_JPEG_QUALITY, 80])
    finally:
        db.close()
    print('alert: %s camera %d %s' % (site, cam, kind), flush=True)

class Watcher(threading.Thread):
    def __init__(self, key, settings, detector, platform):
        super().__init__(daemon=True)
        self.key, self.settings, self.det, self.platform = key, settings, detector, platform
        self.halt = threading.Event()
        self.reset()

    def reset(self):
        self.previous = None
        self.active_until = self.last_check = 0
        self.run_length, self.present, self.last_person = 0, False, 0
        self.vehicles = []       # [box, last seen, times seen]
        self.last_vehicle = 0
        self.learn_until = 0

    def moved(self, frame):
        small = cv2.GaussianBlur(cv2.cvtColor(cv2.resize(frame, (160, 90)), cv2.COLOR_BGR2GRAY), (5, 5), 0)
        before, self.previous = self.previous, small
        return before is None or np.count_nonzero(cv2.absdiff(before, small) > 20) > 40

    def look(self, frame, now):
        """One picture a second. The detector runs only after movement, or every 10 seconds."""
        if self.moved(frame):
            self.active_until = now + 8
        if now > self.active_until and now - self.last_check < 10:
            return
        self.last_check = now
        found = self.det.find(frame)
        site, cam = self.key
        people = [f for f in found if f[0] == 'person']
        self.run_length = self.run_length + 1 if people else 0
        if self.present and now - self.last_person > WAIT:
            self.present = False
        if people:
            self.last_person = now
            self.active_until = max(self.active_until, now + 3)
        if self.run_length >= 2 and not self.present:
            self.present = True
            if self.settings['person']:
                save_alert(site, cam, 'person', frame, found)
        # vehicles: only one that was not already standing there
        new = False
        for _, _, box in (f for f in found if f[0] == 'vehicle'):
            old = next((v for v in self.vehicles if overlap(v[0], box) > 0.4), None)
            if old:
                old[0], old[1], old[2] = box, now, old[2] + 1
                new = new or (old[2] == 2 and now > self.learn_until)
            else:
                self.vehicles.append([box, now, 1])
                self.active_until = max(self.active_until, now + 3)
        self.vehicles = [v for v in self.vehicles if now - v[1] < 600]
        if new and self.settings['vehicle'] and now - self.last_vehicle > WAIT:
            self.last_vehicle = now
            save_alert(site, cam, 'vehicle', frame, found)

    def run(self):
        site, cam = self.key
        name = '%s:%d' % self.key
        while not self.halt.is_set():
            video = None
            try:
                STATUS[name] = 'connecting'
                url = self.platform.start(self.settings['nvr'], cam)
                video = cv2.VideoCapture(url, cv2.CAP_FFMPEG,   # a stalled camera must not hang the watcher
                                         [cv2.CAP_PROP_OPEN_TIMEOUT_MSEC, 20000, cv2.CAP_PROP_READ_TIMEOUT_MSEC, 20000])
                if not video.isOpened():
                    raise RuntimeError('no video')
                self.previous, last = None, 0
                self.learn_until = time.time() + 30
                while not self.halt.is_set() and video.grab():
                    now = time.time()
                    if now - last < 1:
                        continue
                    last = now
                    ok, frame = video.retrieve()
                    if ok:
                        STATUS[name] = 'watching'
                        self.look(frame, now)
                if not self.halt.is_set():
                    raise RuntimeError('video stopped')
            except Exception as e:
                STATUS[name] = 'no video'
                print('%s: %s' % (name, str(e)[:120]), flush=True)
                self.halt.wait(10)
            finally:
                if video is not None:
                    video.release()
        STATUS.pop(name, None)

def tidy():
    """Keep 30 days of alerts, and their photos."""
    db = database()
    try:
        old = [r[0] for r in db.execute('SELECT id FROM alerts WHERE ts < ?', (int((time.time() - 30 * 86400) * 1000),))]
        with db:
            db.executemany('DELETE FROM alerts WHERE id=?', [(i,) for i in old])
        ids = {r[0] for r in db.execute('SELECT id FROM alerts')}
    finally:
        db.close()
    for f in os.listdir(HOME + '/shots'):
        stem = f.split('.')[0]
        if stem.isdigit() and int(stem) not in ids:
            os.remove(HOME + '/shots/' + f)

def main():
    os.makedirs(HOME + '/shots', exist_ok=True)
    db = database()
    db.execute('PRAGMA journal_mode=WAL')
    db.execute('CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, site_id TEXT, type TEXT, cam TEXT, text TEXT, plate TEXT, ts INTEGER)')
    db.execute("CREATE TABLE IF NOT EXISTS watch(site_id TEXT PRIMARY KEY, enabled INTEGER DEFAULT 0, from_h TEXT DEFAULT '22:00', "
               "to_h TEXT DEFAULT '06:00', cams TEXT DEFAULT '[]', person INTEGER DEFAULT 1, vehicle INTEGER DEFAULT 0)")
    db.commit()
    db.close()
    detector, platform = Detector(MODEL), Platform()
    watchers, tidied = {}, 0
    print('Camlite alert engine started', flush=True)
    while True:
        try:
            want = wanted()
            for key, w in list(watchers.items()):
                if key not in want or want[key]['nvr'] != w.settings['nvr']:
                    w.halt.set()
                    w.join(5)
                    platform.stop(w.settings['nvr'], key[1])   # stop the upload from the site
                    del watchers[key]
                else:
                    w.settings = want[key]
            for key, s in want.items():
                if key not in watchers:
                    watchers[key] = Watcher(key, s, detector, platform)
                    watchers[key].start()
            with open(HOME + '/engine-status.json.new', 'w') as f:
                json.dump({'cams': dict(STATUS)}, f)
            os.replace(HOME + '/engine-status.json.new', HOME + '/engine-status.json')
            if time.time() - tidied > 3600:
                tidied = time.time()
                tidy()
        except Exception as e:
            print('engine:', str(e)[:160], flush=True)
        time.sleep(5)

if __name__ == '__main__':
    main()
