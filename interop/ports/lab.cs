using Udibo.OAuth2;
string Ask(string u){Console.WriteLine(u);return Console.ReadLine()!;}
void Check(bool ok,string msg){if(!ok)throw new Exception(msg);Console.Error.WriteLine(msg);}
var n=args[0];var rt=new MemoryRefreshTokenStorage();var ts=new MemoryTokenStorage();
using var http=new HttpClient(new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false,UseProxy=false});
var secret=new Secret("lab-secret");
var c=new DirectClient(new(){Issuer=new(args[1]),ClientId="lab",ClientSecret=secret,RedirectUri=new("http://127.0.0.1:9100/cb"),Scope=Scope.Parse(args[2]),TokenStorage=ts,RefreshTokenStorage=rt,AuthRequestStorage=new MemoryAuthRequestStorage(),TrustedHttpClient=http});
var m=await c.DiscoverAsync();
async Task<string> Login(){
var u=await c.LoginAsync(n=="op"?new(){ExtraParameters=new Dictionary<string,string>{{"prompt","consent"}}}:null);
await c.HandleAuthorizationCallbackAsync(new(Ask(u.Url.AbsoluteUri)));
var id=(await ts.GetAsync())!.IdToken!;
Check((await c.VerifyIdTokenAsync(id)).GetProperty("sub").GetString()==(await c.GetUserInfoAsync()).GetProperty("sub").GetString(),"login userinfo OK");
return id.Expose().Split('.')[0];
}
var kid=await Login();
for(int i=0;i<2;i++){var a=(await rt.GetAsync())!.Expose();await c.RefreshAsync();Check((await rt.GetAsync())!.Expose()!=a,"refresh OK");}
var r=new IntrospectionTokenReader<App,Person>(new(n=="hydra"?"http://127.0.0.1:4445/admin/oauth2/introspect":m.GetProperty("introspection_endpoint").GetString()!),"lab",secret,new(){GetClientAsync=(d,_)=>Task.FromResult<App?>(new App(d.GetProperty("client_id").GetString()!)),GetUserAsync=(d,_)=>Task.FromResult<Person?>(new Person(d.GetProperty("sub").GetString()!))},http);
Check(await r.GetTokenAsync((await c.GetAccessTokenAsync()).Expose())!=null && await r.GetTokenAsync("invalid")==null,"api OK");
Check(Ask("api "+n+" "+(await c.GetAccessTokenAsync()).Expose())=="ok","HTTP OK");
Check(Ask((await c.LogoutAsync(new("http://127.0.0.1:9100/done")))!.Expose()).EndsWith("/done"),"logout OK");
if(args[3]=="switch"){Check(await ts.GetAsync()==null && await rt.GetAsync()==null,"local logout OK");return;}
Ask("rotate "+n);Check(kid!=await Login(),"keys OK");
record App(string Id):IClient;
record Person(string Id):IUser;
