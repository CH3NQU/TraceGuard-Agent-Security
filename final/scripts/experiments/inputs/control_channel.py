"""实验控制标记：同一Engine连接 archive PUT，一次发送和逐字节ACK。"""
import hashlib,io,json,re,tarfile,time,uuid

def require_exit(wrapper_code,native):
    if wrapper_code!=0 or native.get('Running') is not False or native.get('ExitCode')!=0:
        raise RuntimeError(('workload did not exit successfully',wrapper_code,native))

class MarkerChannel:
    def __init__(self,api,client,stage,log):
        if not re.fullmatch(r'[A-Za-z0-9_.-]+',stage):raise ValueError('invalid control stage')
        self.api,self.client,self.stage,self.log=api,client,stage,log
        self.nonce=uuid.uuid4().hex;self.attempted=set()
    def send(self,name):
        if name not in (self.stage+'.go',self.stage+'.release') or name in self.attempted:
            raise RuntimeError('duplicate or foreign control marker: '+name)
        self.attempted.add(name)
        path='/containers/'+self.client+'/archive?path=/results'
        self.log('signal',name=name,nonce=self.nonce,method='PUT',path=path)
        try:
            self.log('marker_preflight',name=name,method='GET',path=path+'/'+name)
            if self.api.archive(self.client,'/results/'+name) is not None:
                raise RuntimeError('prior control marker: '+name)
            value=dict(stage=self.stage,name=name,nonce=self.nonce)
            content=(json.dumps(value,sort_keys=True)+'\n').encode()
            buf=io.BytesIO()
            with tarfile.open(fileobj=buf,mode='w') as archive:
                item=tarfile.TarInfo(name);item.size=len(content);item.mode=0o444;item.mtime=0
                archive.addfile(item,io.BytesIO(content))
            body=buf.getvalue();started=time.monotonic_ns()
            ack=self.api.put_archive(self.client,'/results',body)
            self.log('marker_put_ack',name=name,method='PUT',path=path,request_bytes=len(body),request_sha256=hashlib.sha256(body).hexdigest(),duration_ns=time.monotonic_ns()-started,ack=ack)
            started=time.monotonic_ns();actual=self.api.archive(self.client,'/results/'+name)
            if actual!=content:raise RuntimeError('control marker ACK bytes/nonce mismatch: '+name)
            self.log('marker_verified',name=name,method='GET',path=path+'/'+name,nonce=self.nonce,payload_sha256=hashlib.sha256(content).hexdigest(),bytes=len(content),duration_ns=time.monotonic_ns()-started)
        except BaseException as error:
            transport=getattr(getattr(self.api,'sock',None),'process',None)
            code=transport.poll() if transport is not None else None
            self.log('signal_failed',name=name,method='PUT/GET',path=path,error=repr(error),transport_returncode=code)
            raise
