# High Level Analyzer
# For more information and documentation, please go to https://www.saleae.com/support/extensions-api/extensions/high-level-analyzer-extensions
# RobStride RS00 decoder

import math
import struct


from saleae.analyzers import HighLevelAnalyzer, AnalyzerFrame, StringSetting, NumberSetting, ChoicesSetting

A_RANGE = (-4*math.pi, 4*math.pi) #angle range
V_RANGE = (-33.0, 33.0) #angular velocity range
T_RANGE = (-14.0, 14.0) #torque range
KP_RANGE = (0.0, 500.0)
KD_RANGE = (0.0, 5.0)
RPM_PER_RAD_S = 60/(2*math.pi)

TYPE_NAMES = {
    0:'GET-ID', 1:'CTRL', 2:'FEEDBACK', 3:'ENABLED', 4:'STOP',6:'SET-ZERO',
    7:'SET-ID', 17:'PARAM-READ', 18:'PARAM-WRITE', 21:'FAULT', 22:'DATA-SAVE',
    23:'BAUD', 24:'REPORT', 25:'PROTOCOL'
}

MODES = {0: 'RESET', 1:'CALI', 2:'RUN'}
RUN_MODE = {0:'OPERATION', 1:'POSITION', 2:'VELOCITY', 3:'CURRENT', 5:'CSP'}
PROTOCOLS = {0: 'PRIVATE', 1:'CANOPEN', 2:'MIT'}
BAUDS = {1:'1M', 2:'500K', 3:'250K', 4:'125K'}

#TYPE 2 FAULT BITS 21-16 OF ID
FEEDBACK_FAULTS = {
    5:'UNCALIBRATED', 4:'OVERLOAD', 3:'ENCODER',
    2:'OVER-TEMP', 1:'OVER-CURRENT', 0:'UNDER-VOLTAGE'
}

#TYPE 21 FAULT FEEDBACK FRAME BYTE 0-3
FAULT_BITS = {
    16:'A-PHASE-OVER-CURRENT', 14:'STALL-OVERLOAD', 9:'POS-INITIAL',
    8: 'HARDWARE-ID', 7:'ENCODER-UNCALI', 5:'C-PHASE-OVER-CURRENT',
    4:'B-PHASE-OVER-CURRENT', 3:'OVERVOLTAGE', 2:'UNDERVOLTAGE',
    1:'DRIVER-CHIP', 0:'OVER-TEMP'
}

PARAMS = {
    0X7005:('run_mode', 'B'), 0x7006:('iq_ref', 'f'), 0x700A:('spd_ref', 'f'),
    0x700B:('limit_torque', 'f'), 0x7010:('cur_kp', 'f'), 0x7011:('cur_ki', 'f'),
    0x7014:('cur_filt_gain', 'f'), 0x7016:('loc_ref', 'f'), 0x7017:('limit_spd', 'f'),
    0x7018:('limit_cur', 'f'), 0x7019:('mechPos', 'f'), 0x701A:('iqf', 'f'),
    0x701B:('mechVel', 'f'), 0x701C:('VBUS', 'f'), 0x701E:('loc_kp', 'f'),
    0x701F:('spd_kp', 'f'), 0x7020:('spd_ki', 'f'), 0x7021:('spd_filt_gain', 'f'),
    0x7022:('acc_rad', 'f'), 0x7024:('vel_max', 'f'), 0x7025:('acc_set', 'f'),
    0x7026:('EPScan_time', 'H'), 0x7028:('canTimeout', 'I'), 0x7029:('zero_sta', 'B'),
    0x702A:('damper', 'B'), 0x702B:('add_offset', 'f'), 0x702C:('alveolous_open', 'B'),
    0x702D:('iq_test', 'B'), 0x702E:('dcc_set', 'f')
}

#bit helpers

def uscale(raw, lo, hi):
    """uint16 0..65535 ->lo..hi"""
    return lo + raw*(hi-lo)/65535

def u16be(d,i):
    return int.from_bytes(bytes(d[i:i+2]), 'big')

def u16le(d,i): #little endian used for types 17 and 18
    return int.from_bytes(bytes(d[i:i+2]), 'little')

def hexs(b):
    return ' '.join(f'{x:02X}' for x in b)


# High level analyzers must subclass the HighLevelAnalyzer class.
class Hla(HighLevelAnalyzer):
    # List of settings that a user can set for this High Level Analyzer.



    # An optional list of types this analyzer produces, providing a way to customize the way frames are displayed in Logic 2.
    result_types = {
        'command': {'format': '{{data.summary}}'},
        'feedback': {'format': '{{data.summary}}'},
        'param': {'format': '{{data.summary}}'},
        'system': {'format': '{{data.summary}}'},
        'fault': {'format': '{{data.summary}}'},
        'other': {'format': '{{data.summary}}'},
    }

    field_bubbles = ChoicesSetting(['Yes', 'No'], label='Per-field bubbles')

    def __init__(self):
        self.pending_reads = {}
        self._reset()

    def _reset(self):
        self.start = None
        self.can_id = None
        self.extended = False
        self.remote = False
        self.data = []
        self.byte_times = []
        self.row = {}

    #data tables
    def col(self, **kw):
        for k, v in kw.items():
            self.row[k] = round(v, 4) if isinstance(v, float) else v

    def col_pos(self,rad):
        self.col(pos_rad=rad, pos_deg=math.degrees(rad))

    def col_spd(self, rad_s):
        self.col(spd_rad_s=rad_s, spd_rpm=rad_s*RPM_PER_RAD_S)

    #frame assembly
    def decode(self, frame: AnalyzerFrame):
        t = frame.type
        if t == 'identifier_field':
            self._reset()
            self.start = frame.start_time
            self.can_id = frame.data['identifier']
            self.extended = frame.data.get('extended', False)
            self.remote = frame.data.get('remote_frame', False)
        elif t== 'data_field':
            if self.start is not None:
                self._add_data_field(frame)
        elif t == 'crc_field':
            if self.start is None:
                return None
            out = self._emit(frame.end_time)
            self._reset()
            return out
        elif t == 'can_error':
            self._reset()
        return None

    #lines the bubbles up with each field
    def _add_data_field(self,frame):
        chunk = frame.data['data']
        n = len(chunk)
        step = (frame.end_time - frame.start_time)/n
        t = frame.start_time
        for k, b in enumerate(chunk):
            t_end = frame.end_time if k == n-1 else t +step
            self.data.append(b)
            self.byte_times.append((t, t_end))
            t = t_end

    def time_at_bit(self, bit):
        total = len(self.byte_times)*8
        bit = max(0, min(bit, total))
        if bit == total:
            return self.byte_times[-1][1]
        idx, frac = divmod(bit, 8)
        bs, be = self.byte_times[idx]
        return bs + (be - bs)*(frac/8)

    def _emit(self, end_time):
        d, cid = self.data, self.can_id
        if not self.extended or self.remote or not d:
            return [AnalyzerFrame('other', self.start, end_time, {'id': cid, 'summary': f'ID 0x{cid:X} (not RobStride private)', 'raw': hexs(d)})]
        try:
            kind, head, fields = self.dec_frame(cid, d)
        except(IndexError, struct.error, ValueError, TypeError, KeyError):
            self.row = {'msg': 'malformed'}
            kind, head, fields = 'other', 'malformed', [(0, len(d)*8, 'malformed')]
        raw = hexs(d)
        self.row = {'type': (cid>>24)&0x1F, **self.row}
        if getattr(self, 'field_bubbles', 'Yes') == 'No':
            summary = ' '.join([head] + [t for _, _, t in fields])
            return [AnalyzerFrame(kind, self.start, end_time, {'id': cid, 'summary': summary, 'raw': raw, **self.row})]
        # Leading bubble
        frames = [AnalyzerFrame(kind, self.start, self.time_at_bit(0), {'id': cid, 'summary': head, 'raw': raw, **self.row})]
        for i, (b0, _w, text) in enumerate(fields):
            t0 = self.time_at_bit(b0)
            t1 = self.time_at_bit(fields[i+1][0]) if i+1<len(fields) else end_time
            frames.append(AnalyzerFrame(kind, t0, t1, {'id': cid, 'summary': text, 'raw': raw}))
        return frames

    def dec_frame(self, cid, d):
        ctype = (cid>>24) & 0x1F
        mid = (cid>>8) & 0xFFFF
        low = cid&0xFF
        name = TYPE_NAMES.get(ctype, f'type {ctype}')
        self.col(msg=name)

        if ctype == 0:
            return self.dec_type0(mid, low, d)
        if ctype == 1:
            return self.dec_type1(mid, low, d)
        if ctype == 2:
            return self.dec_feedback(mid, low, d, 'FEEDBACK')
        if ctype == 17:
            return self.dec_read(mid, low, d)
        if ctype == 18:
            return self.dec_write(mid, low, d)
        if ctype == 21:
            return self.dec_fault(mid, d)
        if ctype == 24 and list(d[:6]) != [1, 2, 3, 4, 5, 6]:
            return self.dec_feedback(mid, low, d, 'REPORT')

        host = mid & 0xFF
        self.col(motor=low, host=host)
        head = f'{name} M{low}'
        fields = []
        if ctype == 3:
            pass
        elif ctype == 4:
            clr = d[0] ==1
            self.col(clear_fault=clr)
            fields = [(0, 8, 'clear fault' if clr else 'stop')]
        elif ctype == 6:
            fields = [(0, 8, 'set zero' if d[0] == 1 else f'byte0={d[0]}')]
        elif ctype == 7:
            new_id = (mid>> 8)&0xFF
            self.col(new_id=new_id)
            head += f' -> M{new_id}'
        elif ctype == 22:
            fields = [(0, 64, 'save to flash')]
        elif ctype == 23:
            b = BAUDS.get(d[6], str(d[6]))
            self.col(value=b)
            fields = [(48, 8, f'baud {b} (after power cycle)')]
        elif ctype == 24:
            en = d[6] ==1
            self.col(value='on' if en else 'off')
            fields = [(48, 8, 'report ON' if en else 'report OFF')]
        elif ctype == 25:
            p = PROTOCOLS.get(d[6], str(d[6]))
            self.col(value=p)
            fields = [(48, 8, f'protocol {p} (after power cycle)')]
        else:
            self.col(msg=f'type {ctype}')
            return 'other', f'type {ctype}', [(0, len(d)*8, hexs(d))]
        return 'command', head, fields

    # type 0: get ID / broadcast reply
    def dec_type0(self, mid, low, d):
        if low==0xFE:
            motor = mid & 0xFF
            self.col(motor=motor, msg='ID-REPLY', value=hexs(d))
            return 'system', f'ID-REPLY M{motor}', [(0, 64, 'UID ' + hexs(d))]
        self.col(motor=low, host=(mid >> 0) & 0xFF)
        return 'command', f'GET-ID M{low}', []

    # type 1: operation control
    def dec_type1(self, mid, low, d):
        tor = uscale(mid, *T_RANGE)
        pos = uscale(u16be(d, 0), *A_RANGE)
        spd = uscale(u16be(d, 2), *V_RANGE)
        kp = uscale(u16be(d, 4), *KP_RANGE)
        kd = uscale(u16be(d, 6), *KD_RANGE)
        self.col(motor=low, kp=kp, kd=kd, torque_Nm=tor)
        self.col_pos(pos)
        self.col_spd(spd)
        return 'command', f'CTRL M{low} tff={tor:+.2f}Nm', [
            (0, 16, f'pos={pos:+.3f}rad'),
            (16, 16, f'spd={spd:+.2f}rad/s'),
            (32, 16, f'Kp={kp:.1f}'),
            (48, 16, f'Kd={kd:.2f}'),
        ]

    #type 2 / 24: motor feedback
    def dec_feedback(self, mid, low, d, label):
        motor = mid & 0xFF
        fault = (mid >> 8) & 0x3F
        mode = (mid >> 14) & 0x03
        pos = uscale(u16be(d, 0), *A_RANGE)
        spd = uscale(u16be(d, 2), *V_RANGE)
        tor = uscale(u16be(d, 4), *T_RANGE)
        temp = u16be(d, 6) / 10
        faults = [n for b, n in FEEDBACK_FAULTS.items() if fault & (1 << b)]
        fstr = ','.join(faults) if faults else 'ok'
        self.col(motor=motor, host=low, mode=MODES.get(mode, mode), fault=fstr,
                 torque_Nm=tor, temp_C=temp)
        self.col_pos(pos)
        self.col_spd(spd)
        head = f'{label} M{motor} {MODES.get(mode, mode)} [{fstr}]'
        return 'feedback', head, [
            (0, 16, f'pos={pos:+.3f}rad'),
            (16, 16, f'spd={spd:+.2f}rad/s'),
            (32, 16, f'tq={tor:+.2f}Nm'),
            (48, 16, f'T={temp:.1f}C'),
        ]

    # type 17/18 :parameter access
    def fmt_param(self, idx, raw4):
        name, typ = PARAMS.get(idx, (f'0x{idx:04X}', None))
        if typ == 'f':
            val = struct.unpack('<f', bytes(raw4))[0]
            text = f'{val:.4g}'
        elif typ == 'B':
            val = raw4[0]
            text = RUN_MODE.get(val, str(val)) if idx == 0x7005 else str(val)
        elif typ == 'H':
            val = u16le(raw4, 0)
            text = str(val)
        elif typ == 'I':
            val = int.from_bytes(bytes(raw4), 'little')
            text = str(val)
        else:
            text = hexs(raw4)
        return name, text

    def dec_read(self, mid, low, d):
        idx = u16le(d, 0)
        # Request: low = motor, bits15..8 = host.  Reply: low = host, bits15..8 = motor.
        if self.pending_reads.get((low, mid & 0xFF)) == idx:
            motor, host = mid & 0xFF, low
            status = 'ok' if ((mid >> 8) & 0xFF) == 0 else 'FAILED'
            name, text = self.fmt_param(idx, d[4:8])
            self.pending_reads.pop((host, motor), None)
            self.col(motor=motor, host=host, msg='READ-REPLY', param=name, value=text, status=status)
            return 'param', f'READ-REPLY M{motor}', [
                (0, 16, name), (32, 32, f'= {text}' if status == 'ok' else 'FAILED')]
        motor, host = low, mid & 0xFF
        self.pending_reads[(host, motor)] = idx
        name = PARAMS.get(idx, (f'0x{idx:04X}',))[0]
        self.col(motor=motor, host=host, param=name)
        return 'param', f'READ M{motor}', [(0, 16, name)]

    def dec_write(self, mid, low, d):
        idx = u16le(d, 0)
        name, text = self.fmt_param(idx, d[4:8])
        self.col(motor=low, host=mid & 0xFF, param=name, value=text)
        return 'param', f'WRITE M{low}', [(0, 16, name), (32, 32, f'= {text}')]

    #type 21: fault feedback
    def dec_fault(self, mid, d):
        motor = mid & 0xFF
        fw = int.from_bytes(bytes(d[0:4]), 'little')   # byte order not stated in the manual
        ww = int.from_bytes(bytes(d[4:8]), 'little')
        faults = [n for b, n in FAULT_BITS.items() if fw & (1 << b)]
        fstr = ','.join(faults) if faults else 'none'
        warn = 'over-temp warn' if ww & 1 else 'none'
        self.col(motor=motor, fault=fstr, value=f'warn: {warn}')
        return 'fault', f'FAULT M{motor}', [(0, 32, f'faults: {fstr}'), (32, 32, f'warn: {warn}')]
