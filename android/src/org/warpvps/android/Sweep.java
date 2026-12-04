package org.warpvps.android;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

final class Sweep {
    private static final int WIDTH=24;
    private final Context context;
    private final NativeTools tools;
    private final WarpService.Access access;
    private final String url;
    private final String preferred;
    Sweep(Context context,WarpService.Access access,String url,String preferred) {
        this.context=context.getApplicationContext(); this.tools=new NativeTools(context);
        this.access=access; this.url=url; this.preferred=preferred;
    }
    interface Results { void accept(int index,long latency); }

    void pass(List<Store.Node> nodes,List<Integer> indices,NativeTools.Job job,Results results) throws Exception {
        File folder=new File(context.getCacheDir(),"sweep-"+java.util.UUID.randomUUID());
        if (!folder.mkdir()) throw new IOException("Хранилище проверки недоступно");
        try {
            for(int start=0;start<indices.size() && !job.cancelled;start+=WIDTH) {
                if (WarpService.access!=access) throw new IOException("VPN изменился. Запустите проверку снова");
                List<Integer> batch=indices.subList(start,Math.min(start+WIDTH,indices.size()));
                batch(nodes,batch,job,results,folder);
            }
        } finally {
            File[] files=folder.listFiles();
            if(files!=null) for(File file:files) file.delete();
            folder.delete();
        }
    }

    private void batch(List<Store.Node> nodes,List<Integer> indices,NativeTools.Job job,Results results,File folder)
            throws Exception {
        JSONArray xin=new JSONArray(),xout=new JSONArray(),xrules=new JSONArray();
        xout.put(new JSONObject().put("tag","block").put("protocol","blackhole"));
        xout.put(Config.socks("masque",access.warpPort,access.password));
        JSONArray sin=new JSONArray(),sout=new JSONArray(),srules=new JSONArray();
        JSONArray ports=new JSONArray();
        List<Integer> active=new ArrayList<>();
        List<ServerSocket> reservations=new ArrayList<>();
        File xfile=new File(folder,"xray.json"),sfile=new File(folder,"sing.json");
        int xrayProbe=0,singProbe=0;
        try {
            for (int id:indices) {
                String uri=nodes.get(id).uri;
                try {
                    String core;
                    try { core=Config.engine(uri,preferred); }
                    catch (Exception notCompatible) { core=Config.engine(uri,Config.AUTO); }
                    ServerSocket holder=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"));
                    reservations.add(holder);
                    int port=holder.getLocalPort();
                    String in="in-"+id, out="out-"+id;
                    if(Config.SING.equals(core)) {
                        JSONObject config=Config.sing(uri,access.warpPort,port,access.password);
                        sin.put(config.getJSONArray("inbounds").getJSONObject(0).put("tag",in));
                        sout.put(config.getJSONArray("outbounds").getJSONObject(0).put("tag",out));
                        if(sout.length()==1) sout.put(config.getJSONArray("outbounds").getJSONObject(1));
                        srules.put(new JSONObject().put("inbound",in).put("action","route").put("outbound",out));
                        if(singProbe==0) singProbe=port;
                    } else {
                        JSONObject outbound=Config.vless(uri,out);
                        xin.put(Config.probe(in,port,access.password));
                        xout.put(outbound);
                        xrules.put(new JSONObject().put("type","field").put("inboundTag",new JSONArray().put(in)).put("outboundTag",out));
                        if(xrayProbe==0) xrayProbe=port;
                    }
                    active.add(id);
                    ports.put(port);
                } catch(Exception error) { results.accept(id,-1); }
            }
            if(active.isEmpty() || job.cancelled) return;
            if(xin.length()>0) Store.write(xfile,Config.document(xin,xout)
                    .put("routing",new JSONObject().put("rules",xrules)).toString().getBytes(StandardCharsets.UTF_8));
            if(sin.length()>0) Store.write(sfile,new JSONObject().put("log",new JSONObject().put("level","warn"))
                    .put("inbounds",sin).put("outbounds",sout)
                    .put("route",new JSONObject().put("rules",srules)).toString().getBytes(StandardCharsets.UTF_8));
        } finally {
            for (ServerSocket socket:reservations) socket.close();
        }
        Process xray=null,sing=null;
        try {
            if(xin.length()>0) {
                xray=tools.process(tools.binary("libwarp_xray.so"),"run","-config",xfile.getAbsolutePath());
                job.attach(xray);
            }
            if(sin.length()>0) {
                sing=tools.process(tools.binary("libwarp_sing.so"),"run","-c",sfile.getAbsolutePath());
                job.attach(sing);
            }
            long deadline=android.os.SystemClock.elapsedRealtime()+1200;
            while(!job.cancelled && android.os.SystemClock.elapsedRealtime()<deadline
                    && !(listening(xrayProbe)&&listening(singProbe))
                    && (xray==null||xray.isAlive()) && (sing==null||sing.isAlive())) Thread.sleep(35);
            if (job.cancelled) return;
            if ((xray!=null&&!xray.isAlive()) || (sing!=null&&!sing.isAlive())) {
                // One unsupported configuration should not disable the entire subscription.
                if (indices.size()>1) {
                    int half=indices.size()/2;
                    NativeTools.stop(xray); NativeTools.stop(sing);
                    batch(nodes,indices.subList(0,half),job,results,folder);
                    batch(nodes,indices.subList(half,indices.size()),job,results,folder);
                } else results.accept(indices.get(0),-1);
                return;
            }
            JSONArray latencies=tools.ping(url,ports,access.password,job);
            for (int i=0;i<active.size();i++) results.accept(active.get(i),latencies.optLong(i,-1));
        } finally {
            if(xray!=null) { job.detach(xray); NativeTools.stop(xray); }
            if(sing!=null) { job.detach(sing); NativeTools.stop(sing); }
        }
    }

    private boolean listening(int port) {
        if(port==0) return true;
        try(java.net.Socket socket=new java.net.Socket()) {
            socket.connect(new java.net.InetSocketAddress("127.0.0.1",port),40);
            return true;
        } catch (IOException ignored) { return false; }
    }
}
