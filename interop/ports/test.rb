require 'udibo/oauth2'
include Udibo::OAuth2
STDOUT.sync=true
def ask(s)
 puts s
 STDIN.gets.strip
end
n,issuer,scope,mode=ARGV
rt=MemoryRefreshTokenStorage.new;ts=MemoryTokenStorage.new
c=DirectClient.new(issuer:issuer,client_id:'lab',client_secret:Secret.new('lab-secret'),redirect_uri:'http://127.0.0.1:9100/cb',auth_request_storage:MemoryAuthRequestStorage.new,refresh_token_storage:rt,token_storage:ts,allow_private_network:true,allow_insecure_endpoints:true)
login=lambda do
 t=c.callback(ask(c.authorize(scope:scope,extra:n=='op' ? {'prompt'=>'consent'} : {})))
 url=JSON.parse(Net::HTTP.get(URI(issuer.delete_suffix('/')+'/.well-known/openid-configuration')))['userinfo_endpoint']
 raise unless JSON.parse(c.request(method:'GET',url:url).body)['sub']==c.user['sub']
 puts 'login userinfo OK'
 t['id_token'].expose.split('.')[0]
end
kid=login.call
2.times do
 before=rt.get.expose
 c.refresh
 raise if before==rt.get.expose
end
puts 'refresh OK'
reader=IntrospectionTokenReader.new(introspection_endpoint:"https://127.0.0.1:9111/#{n}",client_id:"lab",client_secret:Secret.new("lab-secret"),get_client:->(d){Struct.new(:id).new(d["client_id"])},transport:NetHttpTransport.new(allow_private_network:true))
raise unless reader.get_token(ts.get.access_token.expose) && !reader.get_token("invalid")
puts 'api OK'
raise unless ask('api '+n+' '+ts.get.access_token.expose)=='ok'
raise unless ask(c.logout(return_to:'http://127.0.0.1:9100/done').expose).end_with?('/done')
if mode == "switch"
 raise if ts.get || rt.get
 exit
end
ask("rotate #{n}")
raise if kid==login.call
puts 'keys OK'
