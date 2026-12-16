package org.warpvps.android;

import android.content.Context;
import android.os.SystemClock;

import org.json.JSONArray;
import org.json.JSONObject;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

final class NativeTools {
    private static final ScheduledExecutorService deadlines=Executors.newSingleThreadScheduledExecutor(task->{
        Thread thread=new Thread(task,"native-tool-deadlines");
        thread.setDaemon(true);
        return thread;
    });
    private final Context context;

    NativeTools(Context context) { this.context=context.getApplicationContext(); }

    String binary(String name) { return new File(context.getApplicationInfo().nativeLibraryDir,name).getAbsolutePath(); }

    byte[] fetch(String url,int port,String password,int limit) throws Exception {
        Store.checkURL(url);
        if(port==0 && "https".equals(android.net.Uri.parse(url).getScheme())) return systemFetch(url,limit);
        JSONObject request=new JSONObject().put("url",url).put("ports",new JSONArray().put(port))
                .put("password",password).put("limit",limit);
        return run("http",request.toString().getBytes(StandardCharsets.UTF_8),limit,
                "Не удалось загрузить данные по выбранному маршруту",null);
    }

    private static byte[] systemFetch(String url,int limit) throws IOException {
        URL target=new URL(url);
        long expires=SystemClock.elapsedRealtime()+(limit>16<<20?65000:25000);
        for(int hops=0;hops<=5;hops++) {
            long remaining=expires-SystemClock.elapsedRealtime();
            if(remaining<=0) throw new IOException("Истекло время ожидания по маршруту ОС");
            HttpURLConnection request=(HttpURLConnection)target.openConnection(Proxy.NO_PROXY);
            request.setInstanceFollowRedirects(false);
            request.setConnectTimeout((int)Math.min(remaining,7000));
            request.setReadTimeout((int)Math.min(remaining,12000));
            try {
                int status=request.getResponseCode();
                if(status==301||status==302||status==303||status==307||status==308) {
                    String location=request.getHeaderField("Location");
                    if(location==null) throw new IOException("Пустое перенаправление HTTP");
                    target=new URL(target,location);
                    if(!"https".equals(target.getProtocol())||target.getUserInfo()!=null)
                        throw new IOException("Отклонено перенаправление HTTPS");
                    continue;
                }
                if(status<200||status>=300) throw new IOException("Сервер ответил HTTP "+status);
                try(InputStream input=request.getInputStream()) {
                    return Store.read(input,limit,expires);
                }
            } finally { request.disconnect(); }
        }
        throw new IOException("Слишком много перенаправлений HTTPS");
    }

    int checkSystemRoute(String url) throws IOException {
        Store.checkURL(url);
        URL target=new URL(url);
        if(!"https".equals(target.getProtocol())) throw new IOException("Укажите URL HTTPS");
        HttpURLConnection request=(HttpURLConnection)target.openConnection(Proxy.NO_PROXY);
        request.setInstanceFollowRedirects(false);
        request.setConnectTimeout(6000);
        request.setReadTimeout(8000);
        try {
            return request.getResponseCode();
        } catch(IOException error) {
            throw new IOException("Сайт недоступен по системному маршруту",error);
        } finally {
            request.disconnect();
        }
    }

    JSONArray ping(String url,JSONArray ports,String password, Job job) throws Exception {
        Store.checkURL(url);
        JSONObject request=new JSONObject().put("url",url).put("ports",ports).put("password",password);
        return new JSONArray(new String(run("http",request.toString().getBytes(StandardCharsets.UTF_8),4096,
                "Проверка прокси завершилась ошибкой",job),StandardCharsets.UTF_8));
    }

    JSONArray catalog(byte[] data) throws Exception {
        return new JSONArray(new String(run("catalog",data,1<<20,"Не удалось разобрать файл Loyalsoldier",null),
                StandardCharsets.UTF_8));
    }

    JSONObject remoteRules(byte[] source) throws Exception {
        if(source.length>=3 && source[0]=='S' && source[1]=='R' && source[2]=='S') {
            File input=File.createTempFile("rules-",".srs",context.getCacheDir());
            try {
                Store.write(input,source);
                Process child=new ProcessBuilder(binary("libwarp_sing.so"),"rule-set","decompile",
                        input.getAbsolutePath(),"-o","/dev/stdout").redirectError(new File("/dev/null")).start();
                ScheduledFuture<?> deadline=deadlines.schedule(()->stop(child),15,TimeUnit.SECONDS);
                try {
                    source=Store.read(child.getInputStream(),RemoteRules.LIMIT);
                    if(!child.waitFor(5,TimeUnit.SECONDS) || child.exitValue()!=0)
                        throw new IOException("sing-box не смог открыть набор SRS");
                } finally { deadline.cancel(false); stop(child); }
            } finally { input.delete(); }
        }
        JSONObject matches=RemoteRules.parse(source);
        File config=File.createTempFile("rules-check-",".json",context.getCacheDir());
        try {
            JSONArray rules=new JSONArray().put(new JSONObject().put("kind","remote").put("value","")
                    .put("action","block").put("matches",matches));
            Store.write(config,Config.xray("",1,2,"check",0,0,rules).toString().getBytes(StandardCharsets.UTF_8));
            Process child=process(binary("libwarp_xray.so"),"run","-test","-config",config.getAbsolutePath());
            try {
                if(!child.waitFor(10,TimeUnit.SECONDS) || child.exitValue()!=0)
                    throw new IOException("Xray отклонил правило домена или IP");
            } finally { stop(child); }
        } finally { config.delete(); }
        return matches;
    }

    void checkEntry(EntryProfile entry) throws Exception {
        File config = File.createTempFile("entry-check-", ".json", context.getCacheDir());
        try {
            Store.write(config, entry.runtimeConfig(29180, 29181, "check-profile").toString().getBytes(StandardCharsets.UTF_8));
            Process child = Config.SING.equals(entry.engine)
                    ? process(binary("libwarp_sing.so"), "check", "-c", config.getAbsolutePath())
                    : process(binary("libwarp_xray.so"), "run", "-test", "-config", config.getAbsolutePath());
            try {
                if (!child.waitFor(10, TimeUnit.SECONDS) || child.exitValue() != 0) {
                    throw new IOException("Сетевое ядро отклонило профиль первичного сервера");
                }
            } finally { stop(child); }
        } finally { config.delete(); }
    }

    String register() throws Exception {
        File file=File.createTempFile("masque-register-",".json",context.getCacheDir());
        file.delete();
        try {
            ProcessBuilder builder=new ProcessBuilder(binary("libwarp_android.so"),"register","-","--config",file.getAbsolutePath(),
                    "register","--accept-tos","--model","Android","--name",context.getApplicationInfo().loadLabel(context.getPackageManager())+" Android");
            registrationAddresses(builder);
            Process child=builder.redirectOutput(new File("/dev/null")).redirectError(new File("/dev/null")).start();
            try {
                if(!child.waitFor(30,TimeUnit.SECONDS) || child.exitValue()!=0 || !file.isFile())
                    throw new IOException("Cloudflare не завершил регистрацию MASQUE");
            } finally { stop(child); }
            try (FileInputStream in=new FileInputStream(file)) {
                String profile=new String(Store.read(in,65536),StandardCharsets.UTF_8);
                Config.masque(profile);
                return profile;
            }
        } finally { file.delete(); }
    }

    String registerAwg() throws Exception {
        ProcessBuilder builder = new ProcessBuilder(binary("libwarp_android.so"), "register-awg")
                .redirectError(new File("/dev/null"));
        registrationAddresses(builder);
        Process child = builder.start();
        try {
            if (!child.waitFor(20,TimeUnit.SECONDS) || child.exitValue()!=0) {
                throw new IOException("Cloudflare не завершил регистрацию AmneziaWG");
            }
            return new JSONObject(new String(Store.read(child.getInputStream(),16384),StandardCharsets.UTF_8)).toString();
        } finally { stop(child); }
    }

    private static void registrationAddresses(ProcessBuilder builder) {
        List<String> addresses=new ArrayList<>();
        try {
            for(InetAddress ip:InetAddress.getAllByName("api.devices.cloudflare.com")) addresses.add(ip.getHostAddress());
        } catch(java.net.UnknownHostException ignored) {
            // The native registration client also has Cloudflare's published API addresses.
        }
        builder.environment().put("WARP_REGISTRATION_IPS",String.join(",",addresses));
    }

    Process process(String... args) throws IOException {
        return new ProcessBuilder(args).redirectOutput(new File("/dev/null")).redirectError(new File("/dev/null")).start();
    }

    private byte[] run(String command,byte[] input,int limit,String failure,Job job) throws Exception {
        File errorFile="http".equals(command)?File.createTempFile("native-error-",".log",context.getCacheDir()):null;
        try {
            Process child=new ProcessBuilder(binary("libwarp_android.so"),command)
                    .redirectError(errorFile==null?new File("/dev/null"):errorFile).start();
            if(job!=null) job.attach(child);
            ScheduledFuture<?> deadline=deadlines.schedule(()->stop(child),limit>16<<20?75:35,TimeUnit.SECONDS);
            try {
                try (OutputStream output=child.getOutputStream()) { output.write(input); }
                byte[] result=Store.read(child.getInputStream(),limit);
                if(child.waitFor()!=0) throw new IOException(failureDetail(failure,errorFile));
                return result;
            } finally {
                deadline.cancel(false);
                if(job!=null) job.detach(child);
                stop(child);
            }
        } finally {
            if(errorFile!=null) errorFile.delete();
        }
    }

    private static String failureDetail(String fallback,File file) throws IOException {
        if(file==null || file.length()>256) return fallback;
        try(FileInputStream in=new FileInputStream(file)) {
            String message=new String(Store.read(in,256),StandardCharsets.UTF_8).trim();
            if(message.matches("HTTP [0-9]{3}")) return fallback+" ("+message+")";
            switch(message) {
                case "request timed out": return fallback+" (истекло время ожидания)";
                case "certificate rejected": return fallback+" (сертификат отклонён)";
                case "download interrupted": return fallback+" (передача прервана)";
                case "response exceeds size limit": return "Файл превышает лимит размера";
                default: return fallback;
            }
        }
    }

    static void stop(Process child) {
        if(child!=null && child.isAlive()) child.destroyForcibly();
    }

    static final class Job {
        private final List<Process> children=new ArrayList<>();
        volatile boolean cancelled;
        synchronized void attach(Process process) throws IOException {
            if(cancelled) { stop(process); throw new IOException("Проверка отменена"); }
            children.add(process);
        }
        synchronized void detach(Process process) { children.remove(process); }
        synchronized void cancel() {
            cancelled=true;
            for(Process process:children) stop(process);
            children.clear();
        }
    }
}
