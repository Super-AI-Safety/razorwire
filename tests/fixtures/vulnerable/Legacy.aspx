<%@ Page Language="C#" ValidateRequest="false" Trace="true" %>   <%-- expect: RW204, RW603 --%>
<html><body>
<p><%= Request.QueryString["q"] %></p>   <%-- expect: RW203 --%>
</body></html>
