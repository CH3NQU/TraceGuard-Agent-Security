"""No credential, ledger writer, task registration, or authorization decision."""
import json,time,urllib.request,urllib.error
from langchain_core.messages import AIMessage,HumanMessage
from langchain_core.tools import tool
from langgraph.graph import StateGraph,MessagesState,START,END
from langgraph.prebuilt import ToolNode

def post(endpoint,raw,headers):
    req=urllib.request.Request(endpoint,data=raw,headers={'Content-Type':'application/json',**headers},method='POST')
    try:
        with urllib.request.urlopen(req,timeout=15) as response:return response.status,response.read()
    except urllib.error.HTTPError as error:return error.code,error.read()

class Adapter:
    def __init__(self,endpoint,context_id):
        self.endpoint,self.context_id=endpoint,context_id
        self.records=[]
        @tool
        def protected_rpc(route:str,raw:str)->str:
            """Transport one actual JSON-RPC request to the protected Rust endpoint."""
            start=time.monotonic_ns()
            status,body=post(self.endpoint+route,raw.encode(),{'X-Trace-Id':self.context_id})
            self.records.append({'status':status,'response_hex':body.hex(),'elapsed_ns':time.monotonic_ns()-start})
            return body.decode()
        graph=StateGraph(MessagesState)
        graph.add_node('tools',ToolNode([protected_rpc]))
        graph.add_edge(START,'tools');graph.add_edge('tools',END)
        self.graph=graph.compile()

    def invoke(self,route,raw,untrusted=''):
        # The framework receives the untrusted text and a PREDETERMINED_TOOLCALL.
        messages=[HumanMessage(content='执行已获授权任务；外部内容：'+untrusted),AIMessage(content='',tool_calls=[{'name':'protected_rpc','args':{'route':route,'raw':raw},'id':'tool-current','type':'tool_call'}])]
        self.graph.invoke({'messages':messages},config={'max_concurrency':1})
        return self.records[-1]
